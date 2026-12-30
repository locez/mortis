//! Shared startup utilities, root resolution, target canonicalization for
//! lifecycle hooks, probe target extraction, and Tokio signal helpers.

use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::task::{Poll, Waker};
use std::thread;

use mortis_plan::{ExecReport, ExecSummary, SCHEMA_VERSION};
use mortis_solver::{SolverConfig, SolverData, canonicalize_target};
use mortis_store::config::PortageConfig;
use mortis_store::hooks::{HookDiscovery, normalize_abs_path};
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::user_db::lookup_gid;

use crate::args::prune::{FlagTokenScanner, ScannedToken};
use crate::args::{CommandKind, NativePaths, Output};
use crate::hook_exec::{HookContext, HookRunError, PostHookOutcome, PreResolveOutcome};
use crate::output::{ColorChoice, Style};
use crate::{hook_exec, prompt, weave_out, wiring};

/// Shared E2-07 root-path normalizer for CLI `--root`/`--config-root` and env
/// `ROOT`/`PORTAGE_CONFIGROOT`/`PORTAGE_OVERRIDE_EPREFIX`:
/// - Trims surrounding whitespace (when UTF-8); returns `None` if empty so
///   callers can fall back cleanly instead of targeting CWD (`PathBuf::from("")`).
/// - Lexically absolutizes relative paths against `cwd` and collapses `///`,
///   `.`, and `..` via [`normalize_abs_path`].
pub(crate) fn normalize_root_opt(raw: Option<&OsStr>, cwd: &Path) -> Option<PathBuf> {
    let raw = raw?;
    let trimmed: &OsStr = match raw.to_str() {
        Some(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            OsStr::new(t)
        }
        None => {
            if raw.is_empty() {
                return None;
            }
            raw
        }
    };
    Some(normalize_abs_path(Path::new(trimmed), cwd))
}

/// Normalizes an explicit CLI `--root` / `--config-root` argument value using
/// the process CWD, mapping empty or whitespace-only values to `"/"` so
/// `--root ""` / `--config-root "   "` never target relative CWD (E2-07).
pub(crate) fn parse_cli_root_path(raw: OsString) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    normalize_root_opt(Some(raw.as_os_str()), &cwd).unwrap_or_else(|| PathBuf::from("/"))
}

/// Resolves [`SolverConfig`] from explicit CLI overrides, falling back to
/// non-empty `PORTAGE_CONFIGROOT` (then `PORTAGE_OVERRIDE_EPREFIX`, matching
/// Portage `LocationsManager.__init__`) and `ROOT` process env vars, then `/`.
/// All paths are normalized through [`normalize_root_opt`] (E2-07).
pub(crate) fn solver_config(paths: &NativePaths) -> SolverConfig {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    solver_config_with_cwd(paths, &cwd, |k| std::env::var_os(k))
}

#[cfg(test)]
pub(crate) fn solver_config_with(
    paths: &NativePaths,
    env: impl Fn(&str) -> Option<OsString>,
) -> SolverConfig {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    solver_config_with_cwd(paths, &cwd, env)
}

/// Returns `root` when non-empty, or `"/"` when `SolverConfig.root` was left
/// unset (empty) so [`mortis_store::config::LoadOptions::with_unset_root`] can
/// honor `make.conf` `ROOT`.
pub(crate) fn effective_root_or_slash(root: &Path) -> &Path {
    if root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        root
    }
}

pub(crate) fn solver_config_with_cwd(
    paths: &NativePaths,
    cwd: &Path,
    env: impl Fn(&str) -> Option<OsString>,
) -> SolverConfig {
    let env_norm = |var: &str| normalize_root_opt(env(var).as_deref(), cwd);
    let config_root = match paths.config_root.as_deref() {
        Some(p) => {
            normalize_root_opt(Some(p.as_os_str()), cwd).unwrap_or_else(|| PathBuf::from("/"))
        }
        None => env_norm("PORTAGE_CONFIGROOT")
            .or_else(|| env_norm("PORTAGE_OVERRIDE_EPREFIX"))
            .unwrap_or_else(|| PathBuf::from("/")),
    };
    let root = match paths.root.as_deref() {
        Some(p) => {
            normalize_root_opt(Some(p.as_os_str()), cwd).unwrap_or_else(|| PathBuf::from("/"))
        }
        None => match env("ROOT") {
            Some(raw) => {
                normalize_root_opt(Some(raw.as_os_str()), cwd).unwrap_or_else(|| PathBuf::from("/"))
            }
            // Neither `--root` nor env `ROOT` was supplied: leave unset so
            // `LoadOptions::with_unset_root()` honors `make.conf` `ROOT`.
            None => PathBuf::new(),
        },
    };
    SolverConfig {
        config_root,
        root,
        repo_overrides: paths.repo_overrides.clone(),
        env_overrides: paths.env_overrides.clone(),
    }
}

/// Joins a scoped loader thread cleanly without panicking on thread failure.
pub(crate) fn join_loader<T>(
    handle: thread::ScopedJoinHandle<'_, T>,
    label: &str,
) -> Result<T, String> {
    handle
        .join()
        .map_err(|_| format!("{label} loader thread panicked"))
}

static ATOMIC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Captured ownership and mode metadata for [`atomic_write_safe`] rollbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtomicFileMeta {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

impl AtomicFileMeta {
    /// Reads ownership and permission mode from an existing regular file path.
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        Some(Self {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o7777,
        })
    }
}

/// Atomically writes `bytes` to `target` via an unpredictable dot-prefixed
/// sibling temp file created with `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`),
/// preserves existing `uid:gid` (or sets the `portage` group for new files)
/// and mode via fd-based `fchown` / `fchmod` before `rename`, and fsyncs both
/// file and parent directory.
pub(crate) fn atomic_write_safe(
    target: &Path,
    bytes: &[u8],
    default_mode: u32,
    portage_gid_root: Option<&Path>,
    explicit_meta: Option<AtomicFileMeta>,
) -> io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target {} has no parent directory", target.display()),
        )
    })?;
    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let preserved = explicit_meta.or_else(|| AtomicFileMeta::from_path(target));
    let pid = std::process::id();
    let hasher = RandomState::new();

    let (mut file, tmp_path) = {
        let mut opened = None;
        for attempt in 0..16u32 {
            let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nonce = hasher.hash_one((pid, seq, attempt));
            let candidate = parent.join(format!(".{file_name}.mortis.{pid}.{nonce:016x}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&candidate)
            {
                Ok(f) => {
                    opened = Some((f, candidate));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        opened.ok_or_else(|| {
            io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "failed to create unique temp file next to {}",
                    target.display()
                ),
            )
        })?
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        let final_mode = match preserved {
            Some(meta) => {
                if fchown(&file, Some(meta.uid), Some(meta.gid)).is_err() {
                    let _ = fchown(&file, None, Some(meta.gid));
                }
                meta.mode
            }
            None => {
                if let Some(root) = portage_gid_root
                    && let Some(gid) = lookup_gid(root, "portage")
                        .or_else(|| lookup_gid(Path::new("/"), "portage"))
                {
                    let _ = fchown(&file, None, Some(gid));
                }
                default_mode
            }
        };
        file.set_permissions(fs::Permissions::from_mode(final_mode))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Non-backtracking glob matcher supporting `*`, optional `?`, and optional
/// ASCII case-folding.
pub(crate) fn glob_match(
    pattern: &str,
    text: &str,
    support_qmark: bool,
    ignore_ascii_case: bool,
) -> bool {
    if !support_qmark && !ignore_ascii_case && !pattern.contains('*') {
        return pattern == text;
    }
    let norm = |c: char| {
        if ignore_ascii_case {
            c.to_ascii_lowercase()
        } else {
            c
        }
    };
    let pat: Vec<char> = pattern.chars().map(norm).collect();
    let txt: Vec<char> = text.chars().map(norm).collect();
    let (mut pi, mut ti, mut star_pi, mut star_ti) = (0, 0, None, 0);
    while ti < txt.len() {
        if pi < pat.len() && ((support_qmark && pat[pi] == '?') || pat[pi] == txt[ti]) {
            (pi, ti) = (pi + 1, ti + 1);
        } else if pi < pat.len() && pat[pi] == '*' {
            (star_pi, pi, star_ti) = (Some(pi), pi + 1, ti);
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            (pi, ti) = (sp + 1, star_ti);
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(|&c| c == '*')
}

/// Constructs an empty [`ExecReport`] for no-op plans (`Nothing to merge.` /
/// `Nothing to clean.`).
pub(crate) fn empty_exec_report(dry_run: bool) -> ExecReport {
    ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run,
        items: Vec::new(),
        summary: ExecSummary::default(),
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    }
}

/// Outcome of discovering hooks and executing the `pre-resolve` lifecycle phase.
pub(crate) enum PreResolvePhase {
    /// Proceed with execution using the discovered hooks, context, and outcome.
    Continue {
        discovery: HookDiscovery,
        ctx: HookContext,
        outcome: PreResolveOutcome,
    },
    /// Stop immediately with the given exit code (`1`, `130`, or `143`).
    /// Any `--json` / `--ndjson` error payload has already been emitted.
    Stop(u8),
}

/// Runs hook discovery (`fail_closed = euid == 0 || !read_only`) and
/// `pre-resolve` hooks for a command (`docs/HOOKS.md` §2.1, §2.4, §3.1, §3.4.1).
///
/// Initializes `HookContext.root` from `initial_config.root` when Portage
/// configuration loaded cleanly (honoring `make.conf` `ROOT`, PAR-9) before
/// falling back to `effective_root_or_slash(&cfg.root)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pre_resolve_phase(
    command: &str,
    cfg: &SolverConfig,
    no_hooks: bool,
    read_only: bool,
    targets: &[String],
    initial_config: Option<&PortageConfig>,
    output: Output,
    color: ColorChoice,
) -> Result<PreResolvePhase, String> {
    let fail_closed = is_effective_root() || !read_only;
    let discovery =
        hook_exec::discover_for_command(&cfg.config_root, no_hooks, fail_closed, color)?;
    let effective_root = initial_config
        .map(|c| effective_root_or_slash(&c.root))
        .unwrap_or_else(|| effective_root_or_slash(&cfg.root));
    let ctx = HookContext::new(command, effective_root, &cfg.config_root);
    match hook_exec::run_pre_resolve(
        &discovery,
        &ctx,
        read_only,
        targets,
        initial_config.is_some(),
        color,
    ) {
        Ok(outcome) => Ok(PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        }),
        Err(HookRunError::Cancelled(sig)) => Ok(PreResolvePhase::Stop(sig.exit_code())),
        Err(HookRunError::Aborted { hook, message }) => {
            hook_exec::emit_pre_hook_abort(output, &hook, &message);
            Ok(PreResolvePhase::Stop(1))
        }
    }
}

/// Resolved startup payload returned inside [`ColdStartOutcome::Ready`].
pub(crate) struct ColdStartReady<A> {
    pub(crate) config: PortageConfig,
    pub(crate) args: A,
    pub(crate) discovery: HookDiscovery,
    pub(crate) ctx: HookContext,
}

/// Outcome of the shared two-phase cold-start startup sequence (`load -> replay
/// -> optional write preflight -> pre-resolve -> conditional reload/replay`).
pub(crate) enum ColdStartOutcome<A> {
    /// Proceed with the resolved `PortageConfig`, finalized args, and hook context.
    Ready(Box<ColdStartReady<A>>),
    /// Stop immediately with the given exit code (`1`, `130`, or `143`).
    Stop(u8),
}

/// Command arguments participating in writable two-phase cold-start recovery
/// (`weave`/`upgrade` and `prune`).
pub(crate) trait WritableStartupArgs: Clone {
    fn command_label(&self) -> &'static str;
    fn targets(&self) -> &[String];
    fn no_hooks(&self) -> bool;
    fn is_read_only(&self) -> bool;
    fn preflight_fields(&mut self) -> (&mut bool, &mut bool, Output, bool, ColorChoice);
    fn replay_defaults(
        baseline: &Self,
        config: &PortageConfig,
        preflight_downgraded_pretend: bool,
    ) -> Self;
}

fn preflight_vdb<A: WritableStartupArgs>(
    args: &mut A,
    eroot: &Path,
    downgraded: &mut bool,
) -> Result<bool, String> {
    let (pretend, ask, output, explicit_ask, color) = args.preflight_fields();
    let ok = prompt::preflight_writable(
        &eroot.join("var/db/pkg"),
        pretend,
        ask,
        output == Output::Human,
        explicit_ask,
        color,
    )?;
    if ok && *pretend {
        *downgraded = true;
    }
    Ok(ok)
}

/// Runs the two-phase writable cold-start sequence (`load -> replay -> write
/// preflight -> optional pre-step (e.g. `upgrade --sync`) -> `pre-resolve` ->
/// conditional reload/replay/re-preflight`) shared by `weave`/`upgrade` and
/// `prune`.
pub(crate) fn cold_start_writable<A: WritableStartupArgs>(
    cfg: &SolverConfig,
    baseline: A,
    before_pre_resolve: impl FnOnce(&A) -> Result<Option<u8>, String>,
) -> Result<ColdStartOutcome<A>, String> {
    let initial_config = wiring::load_portage_config(cfg);
    let initial_config_ok = initial_config.is_ok();
    let mut args = baseline.clone();
    let mut preflight_downgraded_pretend = false;
    let mut checked_eroot: Option<PathBuf> = None;

    let initial_eroot = match &initial_config {
        Ok(config) => {
            args = A::replay_defaults(&baseline, config, false);
            config.eroot()
        }
        Err(_) => effective_root_or_slash(&cfg.root).to_path_buf(),
    };
    if !args.is_read_only() {
        if !preflight_vdb(&mut args, &initial_eroot, &mut preflight_downgraded_pretend)? {
            return Ok(ColdStartOutcome::Stop(1));
        }
        checked_eroot = Some(initial_eroot);
    }

    if let Some(code) = before_pre_resolve(&args)? {
        return Ok(ColdStartOutcome::Stop(code));
    }

    let (_, _, output, _, color) = args.preflight_fields();
    let command_label = args.command_label();
    let (discovery, ctx, pre_outcome) = match run_pre_resolve_phase(
        command_label,
        cfg,
        args.no_hooks(),
        args.is_read_only(),
        baseline.targets(),
        initial_config.as_ref().ok(),
        output,
        color,
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(ColdStartOutcome::Stop(code)),
    };

    let (config, ctx) = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(cfg)?;
        args = A::replay_defaults(&baseline, &reloaded, preflight_downgraded_pretend);
        if !args.is_read_only() {
            let eroot = reloaded.eroot();
            if checked_eroot.as_ref() != Some(&eroot)
                && !preflight_vdb(&mut args, &eroot, &mut preflight_downgraded_pretend)?
            {
                return Ok(ColdStartOutcome::Stop(1));
            }
        }
        let refreshed_ctx = HookContext::new(
            command_label,
            effective_root_or_slash(&reloaded.root),
            &reloaded.config_root,
        );
        (reloaded, refreshed_ctx)
    } else {
        (initial_config.expect("initial_config_ok was true"), ctx)
    };

    Ok(ColdStartOutcome::Ready(Box::new(ColdStartReady {
        config,
        args,
        discovery,
        ctx,
    })))
}

/// Runs the two-phase read-only cold-start sequence (`load -> replay ->
/// `pre-resolve` -> conditional reload/replay`) shared by `resolve` and native
/// `fetch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cold_start_readonly<A>(
    command: &str,
    cfg: &SolverConfig,
    no_hooks: bool,
    read_only: bool,
    targets: &[String],
    output: Output,
    mut args: A,
    color_of: impl Fn(&A) -> ColorChoice,
    mut replay: impl FnMut(&PortageConfig) -> A,
) -> Result<ColdStartOutcome<A>, String> {
    let initial_config = wiring::load_portage_config(cfg);
    let initial_config_ok = initial_config.is_ok();
    if let Ok(ref config) = initial_config {
        args = replay(config);
    }

    let (discovery, ctx, pre_outcome) = match run_pre_resolve_phase(
        command,
        cfg,
        no_hooks,
        read_only,
        targets,
        initial_config.as_ref().ok(),
        output,
        color_of(&args),
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(ColdStartOutcome::Stop(code)),
    };

    let (config, ctx) = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(cfg)?;
        args = replay(&reloaded);
        let refreshed_ctx = HookContext::new(
            command,
            effective_root_or_slash(&reloaded.root),
            &reloaded.config_root,
        );
        (reloaded, refreshed_ctx)
    } else {
        (initial_config.expect("initial_config_ok was true"), ctx)
    };

    Ok(ColdStartOutcome::Ready(Box::new(ColdStartReady {
        config,
        args,
        discovery,
        ctx,
    })))
}

/// Maps a `run_post_*` hook batch result to the final process exit code,
/// preserving single-document `--json` purity and `--ndjson` error lines.
pub(crate) fn finish_post_hook_result(
    result: Result<PostHookOutcome, HookRunError>,
    output: Output,
    base_exit: u8,
) -> u8 {
    match result {
        Ok(outcome) => hook_exec::finish_post_hooks(&outcome, output, base_exit),
        Err(HookRunError::Cancelled(sig)) => sig.exit_code(),
        Err(HookRunError::Aborted { .. }) => {
            if base_exit == 0 {
                1
            } else {
                base_exit
            }
        }
    }
}

/// Canonicalizes CLI targets symmetrically for `post-weave` and `post-prune`
/// payloads (`docs/HOOKS.md` §3.4.3 & §3.4.4):
/// - Bare Portage aliases `world` and `system` normalize to `@world` and `@system`.
/// - `@set` targets pass through trimmed.
/// - Bare package names resolve to canonical `cat/pkg[:slot][::repo]` when known.
pub(crate) fn canonicalize_hook_targets(data: &SolverData, targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .filter_map(|t| {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed == "world" {
                return Some("@world".to_owned());
            }
            if trimmed == "system" {
                return Some("@system".to_owned());
            }
            if trimmed.starts_with('@') {
                return Some(trimmed.to_owned());
            }
            Some(canonicalize_target(data, trimmed).unwrap_or_else(|_| trimmed.to_owned()))
        })
        .collect()
}

/// Extracts non-flag target tokens from raw `emerge` arguments passed to
/// `mortis fetch --solver=portage` (`docs/HOOKS.md` §2.4 & §3.4.1).
pub(crate) fn probe_targets(emerge_args: &[OsString]) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanner = FlagTokenScanner::default();
    for raw in emerge_args {
        let tok = raw.to_string_lossy();
        if matches!(
            scanner.classify(Some(tok.as_ref())),
            ScannedToken::Positional
        ) && !tok.is_empty()
        {
            out.push(tok.into_owned());
        }
    }
    out
}

/// Extracts `--config-root` and `--root` overrides placed inside raw `emerge`
/// arguments passed to `mortis fetch --solver=portage` so `pre-resolve` hooks
/// target the same normalized roots as `probe.py`.
pub(crate) fn probe_root_overrides(emerge_args: &[OsString]) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut config_root = None;
    let mut root = None;
    let mut scanner = FlagTokenScanner::default();
    let mut expecting: Option<&'static str> = None;

    for raw in emerge_args {
        let tok = raw.to_str();
        if let Some(which) = expecting.take() {
            let path = parse_cli_root_path(raw.clone());
            if which == "config-root" {
                config_root = Some(path);
            } else {
                root = Some(path);
            }
            let _ = scanner.classify(tok);
            continue;
        }
        match scanner.classify(tok) {
            ScannedToken::DoubleDash => break,
            ScannedToken::Flag => {
                if let Some(s) = tok {
                    if let Some(val) = s.strip_prefix("--config-root=") {
                        config_root = Some(parse_cli_root_path(OsString::from(val)));
                    } else if s == "--config-root" {
                        expecting = Some("config-root");
                    } else if let Some(val) = s.strip_prefix("--root=") {
                        root = Some(parse_cli_root_path(OsString::from(val)));
                    } else if s == "--root" {
                        expecting = Some("root");
                    }
                }
            }
            ScannedToken::FlagValue | ScannedToken::Positional => {}
        }
    }
    (config_root, root)
}

pub(crate) fn emit_signal_notice(
    dash: &Option<weave_out::LiveDashboard>,
    invoked_as: CommandKind,
    color: ColorChoice,
    sig: &str,
) {
    let prefix = format!("mortis {}:", invoked_as.label());
    let msg = format!(
        "{} {sig} received; finishing active merge and stopping...",
        Style::for_stderr(color).paint("33;1", &prefix)
    );
    if let Some(d) = dash {
        d.print_line(&msg);
    } else {
        eprintln!("\n{msg}");
    }
}

pub(crate) fn emit_signal_wait_notice(
    dash: &Option<weave_out::LiveDashboard>,
    invoked_as: CommandKind,
    color: ColorChoice,
    sig: &str,
) {
    let prefix = format!("mortis {}:", invoked_as.label());
    let msg = format!(
        "{} {sig} received again; waiting for active merge/finalization to finish...",
        Style::for_stderr(color).paint("33;1", &prefix)
    );
    if let Some(d) = dash {
        d.print_line(&msg);
    } else {
        eprintln!("\n{msg}");
    }
}

#[derive(Default)]
struct SignalSlotState {
    sig: Option<&'static str>,
    waker: Option<Waker>,
    sync_tx: Option<mpsc::Sender<&'static str>>,
}

pub(crate) struct SignalHub {
    active: Mutex<Vec<(u64, Arc<Mutex<SignalSlotState>>)>>,
    next_id: AtomicU64,
}

impl SignalHub {
    pub(crate) fn new() -> Self {
        Self {
            active: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        sync_tx: Option<mpsc::Sender<&'static str>>,
    ) -> TermSignals {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(Mutex::new(SignalSlotState {
            sig: None,
            waker: None,
            sync_tx,
        }));
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, Arc::clone(&slot)));
        TermSignals {
            id,
            hub: Arc::clone(self),
            slot,
        }
    }

    /// Delivers `sig` to all active subscribers. Returns `false` if no
    /// subscribers are currently registered (caller should terminate).
    pub(crate) fn dispatch(&self, sig: &'static str) -> bool {
        let subscribers: Vec<Arc<Mutex<SignalSlotState>>> = {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            guard.iter().map(|(_, slot)| Arc::clone(slot)).collect()
        };
        if subscribers.is_empty() {
            return false;
        }
        for slot in subscribers {
            let mut st = slot.lock().unwrap_or_else(|e| e.into_inner());
            if st.sig.is_none() {
                st.sig = Some(sig);
            }
            if let Some(waker) = st.waker.take() {
                waker.wake();
            }
            if let Some(tx) = st.sync_tx.take() {
                let _ = tx.send(sig);
            }
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

static SIGNAL_HUB: OnceLock<Arc<SignalHub>> = OnceLock::new();

/// Lazily spawns one persistent process-lifetime signal dispatcher thread so
/// `tokio::signal` handlers installed once are NEVER orphaned when an ephemeral
/// runtime (e.g. `pre-resolve` hook or `upgrade --sync`) exits.
///
/// Whenever no subscriber (`TermSignals`) is active — such as during repository
/// loading, SAT solving, or blocking `prompt::confirm_plan` reads — an incoming
/// `SIGINT`/`SIGTERM` immediately terminates the process cleanly (`130`/`143`).
pub(crate) fn signal_hub() -> &'static Arc<SignalHub> {
    SIGNAL_HUB.get_or_init(|| {
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let hub = Arc::new(SignalHub::new());
        let _ = thread::Builder::new()
            .name("mortis-signal".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = ready_tx.send(());
                    return;
                };
                rt.block_on(async move {
                    use tokio::signal::unix::{SignalKind, signal};
                    let mut sigint = signal(SignalKind::interrupt()).ok();
                    let mut sigterm = signal(SignalKind::terminate()).ok();
                    let _ = ready_tx.send(());
                    if sigint.is_none() && sigterm.is_none() {
                        return;
                    }
                    loop {
                        let sig = std::future::poll_fn(|cx| {
                            if let Some(s) = sigint.as_mut()
                                && s.poll_recv(cx).is_ready()
                            {
                                return Poll::Ready("SIGINT");
                            }
                            if let Some(s) = sigterm.as_mut()
                                && s.poll_recv(cx).is_ready()
                            {
                                return Poll::Ready("SIGTERM");
                            }
                            Poll::Pending
                        })
                        .await;
                        dispatch_term_signal(sig);
                    }
                });
            });
        let _ = ready_rx.recv();
        hub
    })
}

fn dispatch_term_signal(sig: &'static str) {
    let delivered = SIGNAL_HUB.get().is_some_and(|hub| hub.dispatch(sig));
    if !delivered {
        // Never touch Rust stdio locks here (the main thread may hold stdin/stderr
        // locks inside `prompt::confirm_plan`); exit immediately with POSIX code.
        std::process::exit(i32::from(term_signal_exit_code(sig)));
    }
}

/// RAII subscription to process `SIGINT`/`SIGTERM` notifications.
///
/// While alive, incoming termination signals are forwarded to this subscriber
/// instead of immediately exiting; dropping this guard restores immediate
/// `130`/`143` termination when no other subscribers remain.
pub(crate) struct TermSignals {
    id: u64,
    hub: Arc<SignalHub>,
    slot: Arc<Mutex<SignalSlotState>>,
}

impl TermSignals {
    /// Waits for the next `SIGINT`/`SIGTERM` delivered to this subscription
    /// without dropping the registration so repeated signals during atomic
    /// merge/finalization are absorbed instead of hard-exiting the process.
    pub(crate) async fn next_signal(&self) -> &'static str {
        std::future::poll_fn(|cx| {
            let mut st = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sig) = st.sig.take() {
                return Poll::Ready(sig);
            }
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl Drop for TermSignals {
    fn drop(&mut self) {
        let mut guard = self.hub.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(id, _)| *id != self.id);
        drop(guard);
        let mut st = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        st.sync_tx = None;
        st.waker = None;
    }
}

/// Synchronously registers an async `SIGINT`/`SIGTERM` subscription backed by
/// the persistent signal hub (safe to drop and re-register across phases).
pub(crate) fn register_term_signals() -> TermSignals {
    signal_hub().register(None)
}

/// Synchronously registers a channel-backed `SIGINT`/`SIGTERM` subscription
/// for synchronous supervisors such as lifecycle hook execution.
pub(crate) fn register_term_channel(tx: mpsc::Sender<&'static str>) -> TermSignals {
    signal_hub().register(Some(tx))
}

pub(crate) async fn race_term_signal<F, T>(fut: F, sigs: TermSignals) -> Result<T, &'static str>
where
    F: std::future::Future<Output = T>,
{
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(out));
        }
        let mut st = sigs.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sig) = st.sig {
            return Poll::Ready(Err(sig));
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    })
    .await
}

/// Maps `"SIGINT"` / `"SIGTERM"` returned by [`race_term_signal`] /
/// [`TermSignals::next_signal`] to standard POSIX shell exit codes (`130` / `143`).
pub(crate) fn term_signal_exit_code(sig: &str) -> u8 {
    if sig == "SIGINT" { 130 } else { 143 }
}

#[cfg(test)]
#[path = "startup_tests.rs"]
mod tests;
