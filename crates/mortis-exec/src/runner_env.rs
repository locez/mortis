//! Shared ebuild process-control (`PORTAGE_NICENESS`, `PORTAGE_IONICE_COMMAND`)
//! and `src_test` eligibility helpers (`E2-12`, `E3-06`) used by
//! [`crate::portage_runner`] and [`crate::scheduler`].

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{ExitStatus, Stdio};
use std::sync::Mutex as StdMutex;
use std::task::Poll;
use std::time::Duration;

use mortis_plan::ElogEntry;
use mortis_pms::{Cpv, IuseEntry, Keyword, Slot, parse_iuse};
use mortis_store::config::PortageConfig;
use mortis_store::sys::pgrp::ProcessGroupGuard;
use mortis_store::sys::safe_fs::{
    ensure_real_dir_chain, read_regular_to_string_nofollow, remove_path_nofollow,
    verify_existing_real_dir_chain, verify_real_dir,
};
use mortis_store::use_eval::{PkgMeta, UseEvaluator, eval_token_expr};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::build_elogs::{
    collect_build_dir_elogs, has_non_echo_elog_modules, has_non_empty_build_dir_elogs,
};
use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::seam::{BuildRuntimeHandle, BuildTask};

/// Upper bound when reading small `build-info/` control files (`S-06`).
pub(crate) const MAX_BUILD_INFO_BYTES: u64 = 1024 * 1024;

/// Effective CPU and I/O scheduling politeness applied to spawned `ebuild`
/// build processes in `pre_exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChildPoliteness {
    pub(crate) niceness: Option<libc::c_int>,
    pub(crate) sched_batch: bool,
    pub(crate) ioprio_be_lowest: bool,
}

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

/// Resolves default or user-configured child politeness (`PORTAGE_NICENESS`,
/// `PORTAGE_IONICE_COMMAND`). Explicit `"0"` disables both `nice +10` and `SCHED_BATCH`.
pub(crate) fn resolve_child_politeness(
    raw_niceness: Option<&str>,
    raw_ionice_cmd: Option<&str>,
) -> ChildPoliteness {
    let (niceness, sched_batch) = match raw_niceness {
        None => (target_nice_priority(10), true),
        Some(raw) => (
            parse_portage_niceness(raw).and_then(target_nice_priority),
            false,
        ),
    };
    ChildPoliteness {
        niceness,
        sched_batch,
        ioprio_be_lowest: raw_ionice_cmd.is_none(),
    }
}

/// Async-signal-safe `pre_exec` helper applying [`ChildPoliteness`] best-effort.
#[allow(unsafe_code)]
pub(crate) unsafe fn apply_child_politeness_pre_exec(politeness: ChildPoliteness) {
    if let Some(n) = politeness.niceness {
        // SAFETY: `setpriority(2)` on current child is async-signal-safe.
        let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, n) };
    }
    #[cfg(target_os = "linux")]
    if politeness.sched_batch {
        let param = libc::sched_param { sched_priority: 0 };
        // SAFETY: `sched_setscheduler(2)` on `pid == 0` is async-signal-safe.
        let _ = unsafe { libc::sched_setscheduler(0, libc::SCHED_BATCH, &param) };
    }
    #[cfg(target_os = "linux")]
    if politeness.ioprio_be_lowest {
        // SAFETY: `SYS_ioprio_set` with `c_long` args (`aarch64-musl` ABI) is async-signal-safe.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                1 as libc::c_long,
                0 as libc::c_long,
                ((2_i32 << 13) | 7) as libc::c_long,
            )
        };
    }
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
    let allow_raw = config
        .resolve_pkg_var("ALLOW_TEST", cpv_str, slot_str, repo)
        .unwrap_or_default();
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
    // `UseEvaluator::new(config)` natively evaluates `package.env` `FEATURES`
    // and `ALLOW_TEST` in Portage `env > pkg > conf` precedence.
    let eval = UseEvaluator::new(config);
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
        build_id: None,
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

#[derive(Clone, Copy)]
enum ScannedVar {
    Eapi,
    Iuse,
    Restrict,
    Properties,
    Keywords,
}

#[derive(Default)]
struct RawScannedFields {
    eapi: String,
    iuse_raw: String,
    restrict: String,
    properties: String,
    keywords_raw: String,
}

impl RawScannedFields {
    fn assign(&mut self, var: ScannedVar, append: bool, val: &str) {
        match var {
            ScannedVar::Eapi => self.eapi = val.trim().to_owned(),
            ScannedVar::Iuse => push_scanned_field(&mut self.iuse_raw, append, val),
            ScannedVar::Restrict => push_scanned_field(&mut self.restrict, append, val),
            ScannedVar::Properties => push_scanned_field(&mut self.properties, append, val),
            ScannedVar::Keywords => push_scanned_field(&mut self.keywords_raw, append, val),
        }
    }
}

fn push_scanned_field(dst: &mut String, append: bool, val: &str) {
    let trimmed = val.trim();
    if append {
        if !dst.is_empty() && !trimmed.is_empty() {
            dst.push(' ');
        }
    } else {
        dst.clear();
    }
    dst.push_str(trimmed);
}

fn match_var_assignment(line: &str) -> Option<(ScannedVar, bool, &str)> {
    const VARS: &[(&str, ScannedVar)] = &[
        ("EAPI", ScannedVar::Eapi),
        ("IUSE", ScannedVar::Iuse),
        ("RESTRICT", ScannedVar::Restrict),
        ("PROPERTIES", ScannedVar::Properties),
        ("KEYWORDS", ScannedVar::Keywords),
    ];
    for &(name, var) in VARS {
        if let Some(after) = line.strip_prefix(name) {
            if let Some(rest) = after.strip_prefix("+=") {
                return Some((var, true, rest));
            }
            if let Some(rest) = after.strip_prefix('=') {
                return Some((var, false, rest));
            }
        }
    }
    None
}

fn find_closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if quote == '"' && escaped {
            escaped = false;
            continue;
        }
        if quote == '"' && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(idx);
        }
    }
    None
}

pub(crate) fn scan_ebuild_test_meta(ebuild_path: &Path) -> Option<ScannedEbuildTestMeta> {
    let text = fs::read_to_string(ebuild_path).ok()?;
    let mut fields = RawScannedFields {
        eapi: "0".to_owned(),
        ..RawScannedFields::default()
    };

    // Active multiline quoted assignment: `(var, quote_char, append, accumulated_value)`.
    let mut multiline_quote: Option<(ScannedVar, char, bool, String)> = None;
    // Active unquoted backslash-continued assignment: `(var, append, accumulated_value)`.
    let mut multiline_bs: Option<(ScannedVar, bool, String)> = None;

    for raw_line in text.lines() {
        if let Some((var, quote, append, mut acc)) = multiline_quote.take() {
            if let Some(end) = find_closing_quote(raw_line, quote) {
                let piece = raw_line[..end].trim();
                if !piece.is_empty() {
                    if !acc.is_empty() {
                        acc.push(' ');
                    }
                    acc.push_str(piece);
                }
                fields.assign(var, append, &acc);
            } else {
                let piece = raw_line.trim();
                if !piece.is_empty() {
                    if !acc.is_empty() {
                        acc.push(' ');
                    }
                    acc.push_str(piece);
                }
                multiline_quote = Some((var, quote, append, acc));
            }
            continue;
        }

        if let Some((var, append, mut acc)) = multiline_bs.take() {
            let trimmed = raw_line.trim();
            if let Some(before_bs) = trimmed.strip_suffix('\\') {
                let piece = before_bs.trim();
                if !piece.is_empty() {
                    if !acc.is_empty() {
                        acc.push(' ');
                    }
                    acc.push_str(piece);
                }
                multiline_bs = Some((var, append, acc));
            } else {
                let piece = trimmed.split('#').next().unwrap_or(trimmed).trim();
                if !piece.is_empty() {
                    if !acc.is_empty() {
                        acc.push(' ');
                    }
                    acc.push_str(piece);
                }
                fields.assign(var, append, &acc);
            }
            continue;
        }

        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((var, append, rhs_raw)) = match_var_assignment(line) else {
            continue;
        };
        let rhs = rhs_raw.trim();
        if let Some(quote) = rhs.chars().next().filter(|&c| c == '"' || c == '\'') {
            let inner = &rhs[quote.len_utf8()..];
            if let Some(end) = find_closing_quote(inner, quote) {
                fields.assign(var, append, &inner[..end]);
            } else {
                multiline_quote = Some((var, quote, append, inner.trim().to_owned()));
            }
        } else if let Some(before_bs) = rhs.strip_suffix('\\') {
            multiline_bs = Some((var, append, before_bs.trim().to_owned()));
        } else {
            let val = rhs.split('#').next().unwrap_or(rhs).trim();
            fields.assign(var, append, val);
        }
    }

    let iuse = parse_iuse(&fields.iuse_raw).unwrap_or_default();
    let keywords = fields
        .keywords_raw
        .split_whitespace()
        .filter_map(|t| t.parse::<Keyword>().ok())
        .collect();
    Some(ScannedEbuildTestMeta {
        eapi: fields.eapi,
        iuse,
        restrict: fields.restrict,
        properties: fields.properties,
        keywords,
    })
}

/// Collects and dispatches `<build_dir>/temp/logging/*` messages immediately
/// after `pkg_pretend` or on failed source builds (before `fail-clean`) (`PAR-6`).
///
/// - When `PORTAGE_ELOG_SYSTEM` configures non-`echo` modules (`save`,
///   `save_summary`, `mail`, `syslog`, etc.), delegates to a lazily initialized
///   `merge_helper.py` daemon's `elog-process` RPC so persistent plugins run
///   AND drains `mod_echo` entries into `elogs_buf` (falling back to pure-Rust
///   SEC-3 `collect_build_dir_elogs` if daemon dispatch fails).
/// - When only `echo` (or unset) is configured, runs pure-Rust SEC-3
///   `collect_build_dir_elogs` with zero Python startup.
pub(crate) async fn dispatch_build_dir_elogs(
    portage_config: Option<&PortageConfig>,
    task: &BuildTask,
    build_dir: &Path,
    log_path: Option<&Path>,
    elog_daemon: &StdMutex<Option<PortageMergeProvider>>,
    elogs_buf: &StdMutex<Vec<ElogEntry>>,
) {
    let bdir_check = build_dir.to_path_buf();
    let has_elogs = tokio::task::spawn_blocking(move || has_non_empty_build_dir_elogs(&bdir_check))
        .await
        .unwrap_or(false);
    if !has_elogs {
        return;
    }

    let (elog_system, elog_classes) = match portage_config {
        Some(cfg) => (
            cfg.resolve_pkg_var(
                "PORTAGE_ELOG_SYSTEM",
                &task.cpv,
                &task.slot,
                task.repo.as_deref(),
            )
            .or_else(|| cfg.vars.get("PORTAGE_ELOG_SYSTEM").cloned()),
            cfg.resolve_pkg_var(
                "PORTAGE_ELOG_CLASSES",
                &task.cpv,
                &task.slot,
                task.repo.as_deref(),
            )
            .or_else(|| cfg.vars.get("PORTAGE_ELOG_CLASSES").cloned()),
        ),
        None => (None, None),
    };

    if has_non_echo_elog_modules(elog_system.as_deref())
        && let Some(cfg) = portage_config
    {
        let daemon = elog_daemon.lock().ok().map(|mut guard| {
            guard
                .get_or_insert_with(|| {
                    PortageMergeProvider::new(PortageMergeConfig::from_config(cfg))
                })
                .clone()
        });
        if let Some(daemon) = daemon
            && daemon
                .elog_process(
                    &task.cpv,
                    &task.slot,
                    task.repo.as_deref(),
                    build_dir,
                    log_path,
                )
                .await
                .is_ok()
        {
            let entries = daemon.take_elogs();
            if !entries.is_empty()
                && let Ok(mut buf) = elogs_buf.lock()
            {
                buf.extend(entries);
            }
            return;
        }
    }

    let bdir = build_dir.to_path_buf();
    let cpv = task.cpv.clone();
    let entry = tokio::task::spawn_blocking(move || {
        collect_build_dir_elogs(&bdir, &cpv, elog_system.as_deref(), elog_classes.as_deref())
    })
    .await
    .ok()
    .flatten();
    if let Some(entry) = entry
        && let Ok(mut buf) = elogs_buf.lock()
    {
        buf.push(entry);
    }
}

/// Drop guard that restores `image.mortis-orig` back to `image` after applying
/// `PKG_INSTALL_MASK` to a temporary copy for the `package` phase (matching
/// `_emerge/PackagePhase.py` while leaving the unmasked `${D}` intact for merge).
pub(crate) struct RestoreImageGuard {
    pub(crate) image_dir: PathBuf,
    pub(crate) orig_dir: PathBuf,
    pub(crate) eprefix_rel: PathBuf,
    pub(crate) preserve_packdebug_tarball: bool,
    pub(crate) active: bool,
}

impl RestoreImageGuard {
    pub(crate) fn restore_now(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        if self.preserve_packdebug_tarball
            && verify_real_dir(&self.image_dir).is_ok()
            && verify_real_dir(&self.orig_dir).is_ok()
        {
            let tarball_rel = self.eprefix_rel.join("usr/lib/debug/.tarball");
            let debug_rel = self.eprefix_rel.join("usr/lib/debug");
            if let Ok(Some(src_tarball)) =
                verify_existing_real_dir_chain(&self.image_dir, &tarball_rel)
                && let Ok(dst_debug) = ensure_real_dir_chain(&self.orig_dir, &debug_rel)
            {
                let dst_tarball = dst_debug.join(".tarball");
                let _ = remove_path_nofollow(&dst_tarball);
                let _ = fs::rename(&src_tarball, &dst_tarball);
            }
        }
        let _ = remove_path_nofollow(&self.image_dir);
        fs::rename(&self.orig_dir, &self.image_dir)
    }
}

impl Drop for RestoreImageGuard {
    fn drop(&mut self) {
        let _ = self.restore_now();
    }
}

/// RAII cleanup guard for private temporary staging directories created during
/// `FEATURES=packdebug` tarball assembly. Declared BEFORE the child command's
/// [`ProcessGroupGuard`] so abort kills `tar` first, then cleans up.
pub(crate) struct StageDirCleanupGuard {
    path: PathBuf,
}

impl StageDirCleanupGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for StageDirCleanupGuard {
    fn drop(&mut self) {
        let _ = remove_path_nofollow(&self.path);
    }
}

/// Awaits `child`, honoring optional async `cancel` with `-pgid` `SIGTERM` ->
/// `250ms` grace -> `-pgid` `SIGKILL`. Returns `Ok(status)` or `Err(None)` on
/// graceful cancellation (`Err(Some(io_err))` on wait I/O error).
pub(crate) async fn wait_child_with_graceful_cancel(
    child: &mut tokio::process::Child,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    runtime: Option<&BuildRuntimeHandle>,
) -> Result<ExitStatus, Option<io::Error>> {
    let Some(mut rx) = cancel else {
        return child.wait().await.map_err(Some);
    };
    let raced = {
        let mut wait_fut = pin!(child.wait());
        let mut cancel_fut = pin!(async {
            loop {
                if *rx.borrow() {
                    return;
                }
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        });
        poll_fn(|cx| {
            if let Poll::Ready(r) = wait_fut.as_mut().poll(cx) {
                return Poll::Ready(Some(r));
            }
            if cancel_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await
    };
    if let Some(res) = raced {
        return res.map_err(Some);
    }
    if let Some(pid) = child.id() {
        let _ = mortis_store::sys::pgrp::kill_process_group(pid, false);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        let clean_exit = loop {
            if child_exited_unreaped(pid)
                && !crate::admission::linux_sys::has_other_pgid_members(pid)
            {
                break true;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break false;
            }
            tokio::time::sleep((deadline - now).min(Duration::from_millis(10))).await;
        };
        if !clean_exit {
            if let Some(rt) = runtime {
                rt.mark_forced_sigkill();
            }
            // Signal `-pgid` strictly BEFORE reaping `child` so PID/PGID stays pinned.
            let _ = mortis_store::sys::pgrp::kill_process_group(pid, true);
        }
    }
    let _ = child.wait().await;
    Err(None)
}

#[allow(unsafe_code)]
fn child_exited_unreaped(pid: u32) -> bool {
    if pid == 0 || pid > libc::pid_t::MAX as u32 {
        return true;
    }
    // SAFETY: `siginfo_t` is POD; `WNOWAIT` leaves an exited child unreaped (zombie)
    // so its PID/PGID cannot be recycled prior to `child.wait()`.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) };
    if rc == 0 {
        // SAFETY: `si_pid()` is valid when `waitid` returns 0 (`0` while still running).
        unsafe { info.si_pid() == pid as libc::pid_t }
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
    }
}

/// Runs `cmd` in an isolated process group with `.kill_on_drop(true)` and
/// [`ProcessGroupGuard`] so future cancellation never orphans descendants (`O-03`).
pub(crate) async fn run_command_pgrp_status(cmd: &mut Command) -> io::Result<ExitStatus> {
    cmd.process_group(0).kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);
    let status = child.wait().await;
    if let Some(guard) = pg_guard.as_mut() {
        guard.disarm();
    }
    status
}

/// Like [`run_command_pgrp_status`], capturing bounded stderr while `child` runs.
pub(crate) async fn run_command_pgrp_stderr(
    cmd: &mut Command,
) -> io::Result<(ExitStatus, Vec<u8>)> {
    cmd.stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let stderr_task = child.stderr.take().map(|s| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = s.take(64 * 1024).read_to_end(&mut buf).await;
            buf
        })
    });
    let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);
    let status = child.wait().await;
    if let Some(guard) = pg_guard.as_mut() {
        guard.disarm();
    }
    let stderr_bytes = match stderr_task {
        Some(handle) => handle.await.unwrap_or_default(),
        None => Vec::new(),
    };
    Ok((status?, stderr_bytes))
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use mortis_pms::{parse_iuse, parse_keywords};
    use mortis_store::config::PortageConfig;

    use super::{
        ChildPoliteness, apply_child_politeness_pre_exec, pkg_test_allowed,
        resolve_child_politeness, target_nice_priority,
    };

    #[test]
    fn child_politeness_resolution_and_opt_outs() {
        let cases = [
            (None, None, target_nice_priority(10), true, true),
            (Some("0"), None, None, false, true),
            (
                Some("+5"),
                Some("ionice -c 3 -p ${PID}"),
                target_nice_priority(5),
                false,
                false,
            ),
            (Some("15"), Some(""), target_nice_priority(15), false, false),
        ];
        for (raw_n, raw_io, niceness, sched_batch, ioprio_be_lowest) in cases {
            assert_eq!(
                resolve_child_politeness(raw_n, raw_io),
                ChildPoliteness {
                    niceness,
                    sched_batch,
                    ioprio_be_lowest
                }
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_politeness_pre_exec_applies_nice_and_sched_batch() {
        use std::os::unix::process::CommandExt;

        let pol = resolve_child_politeness(None, None);
        let mut cmd = std::process::Command::new("cat");
        cmd.arg("/proc/self/stat");
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || {
                apply_child_politeness_pre_exec(pol);
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn cat /proc/self/stat");
        assert!(out.status.success());
        let stat = String::from_utf8_lossy(&out.stdout);
        let tail = stat.rsplit_once(')').unwrap().1;
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if let Some(exp) = pol.niceness {
            assert_eq!(fields[16].parse::<libc::c_int>().unwrap(), exp);
        }
        let policy: libc::c_int = fields[38].parse().unwrap();
        assert_eq!(policy, libc::SCHED_BATCH);
    }

    #[test]
    fn r2_env3_pkg_test_allowed_honors_package_env_features_and_allow_test_when_precomputed_none() {
        let kws = parse_keywords("amd64").unwrap();
        let iuse = parse_iuse("test").unwrap();
        let check = |cfg: &PortageConfig, restrict: &str, props: &str| {
            pkg_test_allowed(
                cfg,
                "app-misc/demo-1.0",
                "0",
                Some("gentoo"),
                "8",
                &kws,
                &iuse,
                restrict,
                props,
                None,
            )
        };
        let mk_cfg = |globals: &str, conf: Option<(&str, &str)>, env_k: &str, env_v: &str| {
            let mut cfg = PortageConfig::default();
            cfg.make_globals.insert("FEATURES".into(), globals.into());
            if let Some((k, v)) = conf {
                cfg.make_conf.insert(k.into(), v.into());
            }
            cfg.user_package_env
                .push(("app-misc/demo".into(), vec!["pkg.conf".into()]));
            cfg.env_files.insert(
                "pkg.conf".into(),
                BTreeMap::from([(env_k.into(), env_v.into())]),
            );
            cfg
        };

        assert!(check(&mk_cfg("sandbox", None, "FEATURES", "test"), "", ""));
        assert!(!check(
            &mk_cfg("sandbox test", None, "FEATURES", "-test"),
            "",
            ""
        ));
        assert!(check(
            &mk_cfg(
                "sandbox test",
                Some(("ALLOW_TEST", "none")),
                "ALLOW_TEST",
                "network"
            ),
            "test",
            "test_network",
        ));
    }
}
