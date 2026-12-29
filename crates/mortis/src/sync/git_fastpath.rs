//! `ls-remote` tip fast-path helpers and `.git/shallow` maintenance
//! (auto-pruning for managed `!volatile` repositories and actionable bloat
//! warnings for `volatile` repositories).

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::git::{git_repo_prefix, repo_git_envs, run_repo_git};
use super::git_verify::validate_git_operand;
use super::proc::{CmdOutput, SyncCtx, SyncUserSpec, ToolEnv};

/// Retry backoff delays for transient `git clone` / `git fetch` / `git ls-remote`
/// network errors (up to 2 retries = 3 attempts total).
pub(super) const GIT_RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
/// Poll granularity while sleeping between transient retries so signals cancel promptly.
const RETRY_CANCEL_POLL: Duration = Duration::from_millis(100);

/// Managed (`!volatile`) repositories whose `.git/shallow` file exceeds this
/// many entries trigger automatic reflog expiry + unreachable object pruning
/// so future shallow fetches stay fast.
pub(crate) const SHALLOW_PRUNE_THRESHOLD: usize = 8;

/// `volatile` repositories whose `.git/shallow` file has at least this many
/// entries receive a non-fatal actionable warning without touching reflogs.
pub(crate) const SHALLOW_WARN_THRESHOLD: usize = 20;

/// Result of checking whether a remote branch tip already matches local `HEAD`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LsRemoteCheck {
    /// Remote branch tip matches local `HEAD`; `git fetch` can be skipped.
    MatchesHead,
    /// Remote branch differs, could not be determined, or had a fallback error;
    /// caller should proceed with normal `git fetch`.
    NeedsFetch,
    /// Sync was cancelled by signal during `ls-remote`.
    Cancelled,
    /// Permanent authentication/authorization failure surfaced immediately.
    PermanentAuthError(String),
}

/// Returns `true` when `rev` is a valid 40-character hexadecimal git commit SHA.
pub(crate) fn is_valid_commit_sha(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a full upstream tracking ref from `git rev-parse --symbolic-full-name @{u}`
/// (e.g. `refs/remotes/origin/stable`) into `(remote, "refs/heads/<branch>")`.
///
/// Returns `None` for detached HEAD, local-branch upstreams, symbolic `HEAD`,
/// or malformed refs so the caller falls back cleanly to normal `git fetch`.
pub(crate) fn parse_tracking_remote_ref(upstream_full_ref: &str) -> Option<(String, String)> {
    let rest = upstream_full_ref.trim().strip_prefix("refs/remotes/")?;
    let (remote, branch) = rest.split_once('/')?;
    if remote.is_empty()
        || remote.starts_with('-')
        || branch.is_empty()
        || branch == "HEAD"
        || branch.starts_with('-')
    {
        return None;
    }
    Some((remote.to_owned(), format!("refs/heads/{branch}")))
}

/// Builds hardened arguments for
/// `git ... -C <loc> ls-remote --heads --upload-pack=git-upload-pack -- <remote> <remote_ref>`.
pub(crate) fn build_git_ls_remote_args(
    location: &Path,
    remote: &str,
    remote_ref: &str,
    sync_user: Option<&SyncUserSpec>,
) -> Vec<OsString> {
    let mut args = git_repo_prefix(location, sync_user);
    args.push("ls-remote".into());
    args.push("--heads".into());
    args.push("--upload-pack=git-upload-pack".into());
    args.push("--".into());
    args.push(remote.into());
    args.push(remote_ref.into());
    args
}

/// Parses the exact matching `<40-hex-sha>\t<expected_ref>` line from
/// `git ls-remote --heads` output.
pub(crate) fn parse_ls_remote_tip<'a>(stdout: &'a str, expected_ref: &str) -> Option<&'a str> {
    for line in stdout.lines() {
        let line = line.trim_end_matches('\r');
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if refname == expected_ref && is_valid_commit_sha(sha) {
            return Some(sha);
        }
    }
    None
}

/// Returns `true` when `git` stderr indicates a permanent authentication,
/// permission, or host-key failure that should be surfaced directly.
pub(crate) fn is_permanent_git_auth_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    const AUTH_ERRORS: [&str; 11] = [
        "permission denied",
        "authentication failed",
        "could not read username",
        "terminal prompts disabled",
        "invalid username or password",
        "access denied",
        "host key verification failed",
        "returned error: 401",
        "returned error: 403",
        "http 401",
        "http 403",
    ];
    AUTH_ERRORS.iter().any(|pat| lower.contains(pat))
}

/// Classifies whether `git clone` / `git fetch` error output indicates a
/// transient network/TLS/HTTP 5xx/429 failure safe to retry.
pub(crate) fn is_transient_git_error(stderr: &str) -> bool {
    if is_permanent_git_auth_error(stderr) {
        return false;
    }
    let lower = stderr.to_ascii_lowercase();
    const PERMANENT_OTHER: [&str; 6] = [
        "repository not found",
        "not a git repository",
        "destination path",
        "returned error: 404",
        "http 404",
        "does not appear to be a git repository",
    ];
    if PERMANENT_OTHER.iter().any(|pat| lower.contains(pat)) {
        return false;
    }

    const TRANSIENT: [&str; 43] = [
        "connection reset",
        "connection timed out",
        "operation timed out",
        "timed out",
        "timeout",
        "temporary failure in name resolution",
        "could not resolve host",
        "name or service not known",
        "connection refused",
        "network is unreachable",
        "no route to host",
        "broken pipe",
        "early eof",
        "unexpected disconnect",
        "remote end hung up unexpectedly",
        "rpc failed",
        "curl ",
        "gnutls",
        "ssl_connect",
        "ssl connect",
        "tls ",
        "tls handshake",
        "handshake failed",
        "schannel",
        "openssl",
        "http/2 stream",
        "http2 framing",
        "recv failure",
        "send failure",
        "the requested url returned error: 5",
        "returned error: 500",
        "returned error: 502",
        "returned error: 503",
        "returned error: 504",
        "returned error: 429",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "internal server error",
        "too many requests",
        "http 500",
        "http 502",
        "http 503",
    ];
    TRANSIENT.iter().any(|pat| lower.contains(pat))
        || lower.contains("http 504")
        || lower.contains("http 429")
}

pub(super) async fn run_git_with_retry(
    ctx: &SyncCtx,
    args: &[OsString],
    envs: &[(&str, OsString)],
    sync_user: Option<&SyncUserSpec>,
    stage: &StageReporter,
    retry_delays: &[Duration],
    mut before_retry: impl FnMut(),
) -> Result<CmdOutput, String> {
    let total_attempts = retry_delays.len() + 1;
    let mut attempt = 0;
    loop {
        let out = ctx
            .run_command("git", args, envs, sync_user, ToolEnv::Git)
            .await
            .map_err(|e| e.format_message())?;
        if out.success || out.cancelled || attempt >= retry_delays.len() {
            return Ok(out);
        }
        let diag = if out.stderr.trim().is_empty() {
            &out.stdout
        } else {
            &out.stderr
        };
        if !is_transient_git_error(diag) {
            return Ok(out);
        }

        let delay = retry_delays[attempt];
        attempt += 1;
        stage.set(&format!("retrying ({}/{total_attempts})", attempt + 1));
        before_retry();

        if !sleep_cancellable(delay, ctx).await {
            return Ok(CmdOutput {
                success: false,
                status_code: None,
                stdout: String::new(),
                stderr: String::new(),
                cancelled: true,
            });
        }
    }
}

async fn sleep_cancellable(delay: Duration, ctx: &SyncCtx) -> bool {
    let deadline = tokio::time::Instant::now() + delay;
    while tokio::time::Instant::now() < deadline {
        if ctx.procs.is_cancelled() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(RETRY_CANCEL_POLL)).await;
    }
    !ctx.procs.is_cancelled()
}

/// Queries the remote branch tip via `git ls-remote --heads <remote> <remote_ref>`
/// (reusing transient network retries) and compares it against `old_sha`.
pub(crate) async fn check_remote_tip_matches_head(
    location: &Path,
    remote: &str,
    remote_ref: &str,
    old_sha: &str,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
    stage: &StageReporter,
) -> Result<LsRemoteCheck, String> {
    validate_git_operand("remote", remote)?;
    validate_git_operand("remote ref", remote_ref)?;
    let args = build_git_ls_remote_args(location, remote, remote_ref, sync_user);
    let envs = repo_git_envs(location);
    let out = run_git_with_retry(
        ctx,
        &args,
        &envs,
        sync_user,
        stage,
        &GIT_RETRY_DELAYS,
        || {},
    )
    .await?;
    if out.cancelled {
        return Ok(LsRemoteCheck::Cancelled);
    }
    if out.success {
        if let Some(remote_tip) = parse_ls_remote_tip(&out.stdout, remote_ref)
            && remote_tip.eq_ignore_ascii_case(old_sha)
        {
            return Ok(LsRemoteCheck::MatchesHead);
        }
        return Ok(LsRemoteCheck::NeedsFetch);
    }
    let diag = if out.stderr.trim().is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    if is_permanent_git_auth_error(diag) {
        return Ok(LsRemoteCheck::PermanentAuthError(out.concise_error()));
    }
    Ok(LsRemoteCheck::NeedsFetch)
}

/// Counts non-empty shallow boundary entries in `<location>/.git/shallow`,
/// returning `0` if the repository is not shallow or the file is absent.
pub(crate) fn count_shallow_entries(location: &Path) -> usize {
    let Ok(contents) = fs::read_to_string(location.join(".git/shallow")) else {
        return 0;
    };
    contents.lines().filter(|l| !l.trim().is_empty()).count()
}

/// Runs post-sync `.git/shallow` self-healing (`!volatile`) or bloat warning
/// (`volatile`) without ever failing an already-succeeded sync.
pub(crate) async fn maintain_shallow_entries(
    repo: &RepoConfig,
    volatile: bool,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
    stage: &StageReporter,
    outcome: &mut BackendOutcome,
) {
    let before = count_shallow_entries(&repo.location);
    if !volatile {
        if before <= SHALLOW_PRUNE_THRESHOLD {
            return;
        }
        stage.set("pruning shallow");
        if !run_shallow_prune_step(
            &repo.location,
            &[
                "reflog",
                "expire",
                "--expire=now",
                "--expire-unreachable=now",
                "--all",
            ],
            "git reflog expire",
            ctx,
            sync_user,
            outcome,
        )
        .await
        {
            return;
        }
        if !run_shallow_prune_step(
            &repo.location,
            &["prune", "--expire=now"],
            "git prune",
            ctx,
            sync_user,
            outcome,
        )
        .await
        {
            return;
        }

        let after = count_shallow_entries(&repo.location);
        if after < before {
            outcome
                .notes
                .push(format!("pruned .git/shallow entries: {before} -> {after}"));
        }
    } else if before >= SHALLOW_WARN_THRESHOLD {
        let loc = repo.location.display();
        outcome.warnings.push(format!(
            ".git/shallow has {before} entries, which can slow down shallow fetches; \
             clean up with: git -C {loc} reflog expire --expire=now --expire-unreachable=now --all && \
             git -C {loc} prune --expire=now"
        ));
    }
}

async fn run_shallow_prune_step(
    location: &Path,
    sub_args: &[&str],
    label: &str,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
    outcome: &mut BackendOutcome,
) -> bool {
    let args: Vec<OsString> = sub_args.iter().map(OsString::from).collect();
    match run_repo_git(location, &args, ctx, sync_user).await {
        Ok(out) if out.cancelled => false,
        Ok(out) if !out.success => {
            outcome.warnings.push(format!(
                "shallow prune skipped: {label} failed: {}",
                out.concise_error()
            ));
            false
        }
        Err(err) => {
            outcome
                .warnings
                .push(format!("shallow prune skipped: {err}"));
            false
        }
        Ok(_) => true,
    }
}
