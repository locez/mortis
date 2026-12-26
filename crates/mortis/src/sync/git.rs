//! Native `sync-type = git` synchronization backend matching Portage 3.0.83
//! `portage/sync/modules/git/git.py` & `portage/repository/config.py`:
//! Portage-default `--depth 1`, `volatile` convergence (`clean -fdx` +
//! `reset --merge`/`reset --hard`), automatic remote URL sync, safe-directory
//! config + `GIT_CEILING_DIRECTORIES`, transient network retries, `sync-user`
//! privilege dropping, and pre-checkout OpenPGP commit signature verification.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use mortis_plan::RepoSyncStatus;
use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::git_fastpath::{
    LsRemoteCheck, check_remote_tip_matches_head, is_permanent_git_auth_error, is_valid_commit_sha,
    maintain_shallow_entries, parse_tracking_remote_ref,
};
use super::proc::{
    CmdOutput, SyncCtx, SyncUserSpec, TempDirGuard, portage_uid, resolve_effective_sync_user,
};
use super::resolve_openpgp_key_path;

/// Retry backoff delays for transient `git clone` / `git fetch` / `git ls-remote`
/// network errors (up to 2 retries = 3 attempts total).
pub(super) const GIT_RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
/// Poll granularity while sleeping between transient retries so signals cancel promptly.
const RETRY_CANCEL_POLL: Duration = Duration::from_millis(100);

/// Pure Portage-exact `volatile` resolution given explicit `repos.conf` value,
/// repository location, optional directory owner UID (`None` if missing), and
/// optional `portage` account UID.
pub(crate) fn resolve_effective_volatile(
    configured: Option<bool>,
    location: &Path,
    owner_uid: Option<u32>,
    portage_user_uid: Option<u32>,
) -> bool {
    if let Some(v) = configured {
        return v;
    }
    if !location.starts_with("/var/db/repos") {
        return true;
    }
    let Some(uid) = owner_uid else {
        return true;
    };
    !(uid == 0 || portage_user_uid == Some(uid))
}

/// Resolves the effective Portage `volatile` setting for `repo`.
pub(crate) fn effective_volatile(repo: &RepoConfig) -> bool {
    if let Some(v) = repo.volatile {
        return v;
    }
    let owner_uid = fs::metadata(&repo.location).ok().map(|m| m.uid());
    resolve_effective_volatile(None, &repo.location, owner_uid, portage_uid())
}

/// Computes Portage-exact effective fetch depth for an existing git repository.
pub(crate) fn effective_fetch_depth(repo: &RepoConfig, is_shallow: bool, volatile: bool) -> u32 {
    match repo.sync_depth {
        Some(d) => d,
        None if !volatile || is_shallow => 1,
        None => 0,
    }
}

/// Builds colon-separated `GIT_CEILING_DIRECTORIES` containing every ancestor
/// directory of `location` up to `/` so git never walks out to a parent `.git`.
pub(crate) fn build_git_ceiling_directories(location: &Path) -> Option<OsString> {
    let mut out = OsString::new();
    for ancestor in location.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(":");
        }
        out.push(ancestor.as_os_str());
    }
    (!out.is_empty()).then_some(out)
}

fn git_safe_dir_config(location: &Path) -> OsString {
    let mut cfg = OsString::from("safe.directory=");
    cfg.push(location.as_os_str());
    cfg
}

pub(super) fn git_repo_prefix(location: &Path) -> [OsString; 4] {
    [
        OsString::from("-c"),
        git_safe_dir_config(location),
        OsString::from("-C"),
        location.as_os_str().to_os_string(),
    ]
}

pub(super) fn repo_git_envs(location: &Path) -> Vec<(&'static str, OsString)> {
    let mut envs = vec![
        ("GIT_TERMINAL_PROMPT", OsString::from("0")),
        ("LC_ALL", OsString::from("C")),
    ];
    if let Some(ceiling) = build_git_ceiling_directories(location) {
        envs.push(("GIT_CEILING_DIRECTORIES", ceiling));
    }
    envs
}

/// Builds arguments for `git clone` (pure & testable), matching Portage's
/// default `--depth 1` unless `clone-depth` / `sync-depth` is explicitly `0`.
pub(crate) fn build_git_clone_args(repo: &RepoConfig, uri: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["clone".into()];
    let depth = repo.clone_depth.or(repo.sync_depth).unwrap_or(1);
    if depth > 0 {
        args.push("--depth".into());
        args.push(depth.to_string().into());
    }
    for opt in &repo.sync_git_clone_extra_opts {
        args.push(opt.into());
    }
    args.push("--".into());
    args.push(uri.into());
    args.push(repo.location.as_os_str().to_os_string());
    args
}

/// Builds arguments for incremental `git -c safe.directory=<loc> -C <loc> fetch`
/// (pure & testable), matching Portage's depth semantics.
pub(crate) fn build_git_fetch_args(
    repo: &RepoConfig,
    remote: &str,
    is_shallow: bool,
    volatile: bool,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = git_repo_prefix(&repo.location).into_iter().collect();
    args.push("fetch".into());
    let depth = effective_fetch_depth(repo, is_shallow, volatile);
    if depth > 0 {
        args.push("--depth".into());
        args.push(depth.to_string().into());
        args.push("--no-tags".into());
    }
    for opt in &repo.sync_git_pull_extra_opts {
        args.push(opt.into());
    }
    args.push(remote.into());
    args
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

    const TRANSIENT: [&str; 38] = [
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
    ];
    TRANSIENT.iter().any(|pat| lower.contains(pat))
        || lower.contains("internal server error")
        || lower.contains("too many requests")
        || lower.contains("http 500")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("http 504")
        || lower.contains("http 429")
}

/// Synchronizes one `sync-type = git` repository.
pub(crate) async fn sync_git(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    stage: &StageReporter,
) -> BackendOutcome {
    let Some(uri) = repo
        .sync_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return BackendOutcome::failed(format!(
            "repository '{}' has sync-type = git but no sync-uri configured",
            repo.name
        ));
    };

    let sync_user = match resolve_effective_sync_user(repo.sync_user.as_deref()) {
        Ok(u) => u,
        Err(err) => return BackendOutcome::failed(err),
    };

    if repo.location.join(".git").exists() {
        update_existing_repo(repo, uri, ctx, sync_user, stage).await
    } else {
        clone_fresh_repo(repo, uri, ctx, sync_user, stage).await
    }
}

async fn clone_fresh_repo(
    repo: &RepoConfig,
    uri: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let existed_before = repo.location.exists();
    let mut created_target = false;
    if !existed_before {
        if let Some(parent) = repo.location.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent)
        {
            return BackendOutcome::failed(format!(
                "cannot create parent directory {}: {e}",
                parent.display()
            ));
        }
        if let Some(user) = sync_user {
            if let Err(e) = prepare_owned_dir(&repo.location, user) {
                return BackendOutcome::failed(e);
            }
            created_target = true;
        }
    }

    stage.set("cloning");
    let args = build_git_clone_args(repo, uri);
    let clone_envs = [
        ("GIT_TERMINAL_PROMPT", OsString::from("0")),
        ("LC_ALL", OsString::from("C")),
    ];
    let location = &repo.location;
    let out = match run_git_with_retry(
        ctx,
        &args,
        &clone_envs,
        sync_user,
        stage,
        &GIT_RETRY_DELAYS,
        || {
            if created_target {
                let _ = fs::remove_dir_all(location);
                if let Some(user) = sync_user {
                    let _ = prepare_owned_dir(location, user);
                }
            } else if !existed_before && location.exists() {
                let _ = fs::remove_dir_all(location);
            }
        },
    )
    .await
    {
        Ok(o) => o,
        Err(err) => {
            if created_target {
                let _ = fs::remove_dir_all(&repo.location);
            }
            return BackendOutcome::failed(err);
        }
    };
    if out.cancelled {
        if created_target {
            let _ = fs::remove_dir_all(&repo.location);
        }
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !out.success {
        if created_target {
            let _ = fs::remove_dir_all(&repo.location);
        }
        return BackendOutcome::failed(format!("git clone failed: {}", out.concise_error()));
    }

    if repo.sync_git_verify_commit_signature == Some(true) {
        stage.set("verifying signature");
        if let Err(err) = verify_commit_signature(repo, "HEAD", ctx).await {
            return BackendOutcome::failed(err);
        }
    }

    let detail = match git_short_rev(&repo.location, ctx, sync_user).await {
        Some(rev) => format!("cloned @ {rev}"),
        None => "cloned".to_owned(),
    };
    BackendOutcome::native(RepoSyncStatus::Updated, Some(detail))
}

fn prepare_owned_dir(location: &Path, user: SyncUserSpec) -> Result<(), String> {
    fs::create_dir(location).map_err(|e| {
        format!(
            "cannot create repository directory {}: {e}",
            location.display()
        )
    })?;
    if let Err(e) = std::os::unix::fs::chown(location, Some(user.uid), Some(user.gid)) {
        let _ = fs::remove_dir(location);
        return Err(format!(
            "cannot set ownership on {}: {e}",
            location.display()
        ));
    }
    Ok(())
}

async fn update_existing_repo(
    repo: &RepoConfig,
    uri: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let volatile = effective_volatile(repo);
    let old_rev = git_full_rev(&repo.location, ctx, sync_user).await;
    let old_short = old_rev.as_deref().map(short_hash);

    let tracking_full_ref = git_stdout_trimmed(
        &repo.location,
        &["rev-parse", "--symbolic-full-name", "@{u}"],
        ctx,
        sync_user,
    )
    .await;
    let (remote, tracking_remote_ref) = match tracking_full_ref
        .as_deref()
        .and_then(parse_tracking_remote_ref)
    {
        Some((remote, remote_ref)) => (remote, Some(remote_ref)),
        None => (
            resolve_fallback_remote_name(&repo.location, ctx, sync_user).await,
            None,
        ),
    };

    if !volatile {
        let current_url = git_stdout_trimmed(
            &repo.location,
            &["ls-remote", "--get-url", &remote],
            ctx,
            sync_user,
        )
        .await;
        if current_url.as_deref() != Some(uri) {
            let set_url_args: Vec<OsString> = vec![
                "remote".into(),
                "set-url".into(),
                remote.clone().into(),
                uri.into(),
            ];
            let out = match run_repo_git(&repo.location, &set_url_args, ctx, sync_user).await {
                Ok(o) => o,
                Err(err) => return BackendOutcome::failed(err),
            };
            if out.cancelled {
                return BackendOutcome::failed("cancelled".to_owned());
            }
            if !out.success {
                return BackendOutcome::failed(format!(
                    "git remote set-url failed: {}",
                    out.concise_error()
                ));
            }
        }
    }

    if let Some(old_sha) = old_rev.as_deref()
        && is_valid_commit_sha(old_sha)
        && let Some(remote_ref) = tracking_remote_ref.as_deref()
    {
        stage.set("checking");
        match check_remote_tip_matches_head(
            &repo.location,
            &remote,
            remote_ref,
            old_sha,
            ctx,
            sync_user,
            stage,
        )
        .await
        {
            Ok(LsRemoteCheck::MatchesHead) => {
                if repo.sync_git_verify_commit_signature == Some(true) {
                    stage.set("verifying signature");
                    if let Err(err) = verify_commit_signature(repo, "HEAD", ctx).await {
                        return BackendOutcome::failed(err);
                    }
                }
                if !volatile {
                    stage.set("updating");
                    if let Err(err) =
                        converge_managed_repo(&repo.location, "HEAD", ctx, sync_user).await
                    {
                        return BackendOutcome::failed(err);
                    }
                }
                let mut outcome = BackendOutcome::native(
                    RepoSyncStatus::UpToDate,
                    old_short.map(|r| format!("up to date @ {r}")),
                );
                maintain_shallow_entries(repo, volatile, ctx, sync_user, stage, &mut outcome).await;
                return outcome;
            }
            Ok(LsRemoteCheck::NeedsFetch) => {}
            Ok(LsRemoteCheck::Cancelled) => {
                return BackendOutcome::failed("cancelled".to_owned());
            }
            Ok(LsRemoteCheck::PermanentAuthError(err)) => {
                return BackendOutcome::failed(format!("git ls-remote failed: {err}"));
            }
            Err(err) => return BackendOutcome::failed(err),
        }
    }

    let was_shallow = is_shallow_repo(&repo.location, ctx, sync_user).await;
    stage.set("fetching");
    let fetch_args = build_git_fetch_args(repo, &remote, was_shallow, volatile);
    let fetch_envs = repo_git_envs(&repo.location);
    let fetch_out = match run_git_with_retry(
        ctx,
        &fetch_args,
        &fetch_envs,
        sync_user,
        stage,
        &GIT_RETRY_DELAYS,
        || {},
    )
    .await
    {
        Ok(o) => o,
        Err(err) => return BackendOutcome::failed(err),
    };
    if fetch_out.cancelled {
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !fetch_out.success {
        return BackendOutcome::failed(format!("git fetch failed: {}", fetch_out.concise_error()));
    }

    let upstream = match tracking_full_ref {
        Some(u) => u,
        None => resolve_upstream_ref(&repo.location, &remote, ctx, sync_user).await,
    };

    // Verify commit signature BEFORE mutating the working tree so an invalid
    // signature never cleans, resets, or advances the checked-out HEAD.
    if repo.sync_git_verify_commit_signature == Some(true) {
        stage.set("verifying signature");
        if let Err(err) = verify_commit_signature(repo, &upstream, ctx).await {
            return BackendOutcome::failed(err);
        }
    }

    stage.set("updating");
    let update_res = if !volatile {
        converge_managed_repo(&repo.location, &upstream, ctx, sync_user).await
    } else {
        update_volatile_repo(&repo.location, &upstream, ctx, sync_user).await
    };
    if let Err(err) = update_res {
        return BackendOutcome::failed(err);
    }

    let new_rev = git_full_rev(&repo.location, ctx, sync_user).await;
    let new_short = new_rev.as_deref().map(short_hash);

    let mut outcome = if old_rev.is_some() && old_rev == new_rev {
        let msg = new_short.map(|r| format!("up to date @ {r}"));
        BackendOutcome::native(RepoSyncStatus::UpToDate, msg)
    } else {
        let msg = match (old_short, new_short) {
            (Some(old), Some(new)) => Some(format!("{old}..{new}")),
            (None, Some(new)) => Some(format!("updated @ {new}")),
            _ => Some("updated".to_owned()),
        };
        BackendOutcome::native(RepoSyncStatus::Updated, msg)
    };
    maintain_shallow_entries(repo, volatile, ctx, sync_user, stage, &mut outcome).await;
    outcome
}

async fn converge_managed_repo(
    location: &Path,
    upstream: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Result<(), String> {
    let clean_args: Vec<OsString> =
        vec!["clean".into(), "--force".into(), "-d".into(), "-x".into()];
    let clean_out = run_repo_git(location, &clean_args, ctx, sync_user).await?;
    if clean_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !clean_out.success {
        return Err(format!("git clean failed: {}", clean_out.concise_error()));
    }
    git_reset_hard(location, upstream, ctx, sync_user).await
}

async fn update_volatile_repo(
    location: &Path,
    upstream: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Result<(), String> {
    let merge_args: Vec<OsString> = vec!["merge".into(), "--ff-only".into(), upstream.into()];
    let merge_out = run_repo_git(location, &merge_args, ctx, sync_user).await?;
    if merge_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !merge_out.success {
        // Shallow clones (`--depth N`) often produce disjoint grafted histories
        // on subsequent shallow fetches where `merge --ff-only` cannot connect
        // commits; detached HEAD clones likewise cannot fast-forward a branch.
        // Fall back to `git reset --hard <upstream>` ONLY when the repository
        // is shallow or detached AND the working tree has no local edits.
        if can_safe_reset_shallow_or_detached(location, ctx, sync_user).await {
            return git_reset_hard(location, upstream, ctx, sync_user).await;
        }
        return Err(format!(
            "git merge --ff-only failed: {}",
            merge_out.concise_error()
        ));
    }
    Ok(())
}

async fn git_reset_hard(
    location: &Path,
    upstream: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Result<(), String> {
    let reset_args: Vec<OsString> = vec!["reset".into(), "--hard".into(), upstream.into()];
    let reset_out = run_repo_git(location, &reset_args, ctx, sync_user).await?;
    if reset_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !reset_out.success {
        return Err(format!(
            "git reset --hard failed: {}",
            reset_out.concise_error()
        ));
    }
    Ok(())
}

async fn resolve_fallback_remote_name(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> String {
    if let Some(branch) = git_stdout_trimmed(
        location,
        &["rev-parse", "--abbrev-ref", "HEAD"],
        ctx,
        sync_user,
    )
    .await
        && branch != "HEAD"
    {
        let key = format!("branch.{branch}.remote");
        if let Some(remote) =
            git_stdout_trimmed(location, &["config", "--get", &key], ctx, sync_user).await
        {
            return remote;
        }
    }
    "origin".to_owned()
}

async fn resolve_upstream_ref(
    location: &Path,
    remote: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> String {
    if let Some(u) = git_stdout_trimmed(
        location,
        &["rev-parse", "--symbolic-full-name", "@{u}"],
        ctx,
        sync_user,
    )
    .await
    {
        return u;
    }
    let remote_head = format!("refs/remotes/{remote}/HEAD");
    if let Some(sym) = git_stdout_trimmed(
        location,
        &["symbolic-ref", "--quiet", &remote_head],
        ctx,
        sync_user,
    )
    .await
    {
        return sym;
    }
    if let Some(branch) = git_stdout_trimmed(
        location,
        &["rev-parse", "--abbrev-ref", "HEAD"],
        ctx,
        sync_user,
    )
    .await
        && branch != "HEAD"
    {
        let candidate = format!("refs/remotes/{remote}/{branch}");
        if git_stdout_trimmed(
            location,
            &["rev-parse", "--verify", "--quiet", &candidate],
            ctx,
            sync_user,
        )
        .await
        .is_some()
        {
            return candidate;
        }
    }
    "FETCH_HEAD".to_owned()
}

async fn is_shallow_repo(location: &Path, ctx: &SyncCtx, sync_user: Option<SyncUserSpec>) -> bool {
    git_stdout_trimmed(
        location,
        &["rev-parse", "--is-shallow-repository"],
        ctx,
        sync_user,
    )
    .await
    .is_some_and(|v| v == "true")
}

async fn can_safe_reset_shallow_or_detached(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> bool {
    let is_shallow = is_shallow_repo(location, ctx, sync_user).await;
    let is_detached = git_stdout_trimmed(
        location,
        &["rev-parse", "--abbrev-ref", "HEAD"],
        ctx,
        sync_user,
    )
    .await
    .is_some_and(|v| v == "HEAD");
    if !is_shallow && !is_detached {
        return false;
    }
    let status_args: Vec<OsString> = vec!["status".into(), "--porcelain".into()];
    match run_repo_git(location, &status_args, ctx, sync_user).await {
        Ok(out) => out.success && out.stdout.trim().is_empty(),
        Err(_) => false,
    }
}

async fn verify_commit_signature(
    repo: &RepoConfig,
    target_ref: &str,
    ctx: &SyncCtx,
) -> Result<(), String> {
    let key_path = resolve_openpgp_key_path(repo)?;
    let mut verify_args: Vec<OsString> = git_repo_prefix(&repo.location).into_iter().collect();
    verify_args.push("verify-commit".into());
    verify_args.push(target_ref.into());

    let _temp_gnupg: Option<TempDirGuard>;
    let mut envs = repo_git_envs(&repo.location);

    if let Some(key) = key_path {
        let gnupg_dir = TempDirGuard::create("sync-gnupg")
            .map_err(|e| format!("failed to create temporary GNUPGHOME for verification: {e}"))?;
        // Ephemeral keyring contains only the pinned OpenPGP key file; trust it
        // regardless of host `~/.gitconfig` `gpg.minTrustLevel`.
        let _ = fs::write(gnupg_dir.path().join("gpg.conf"), "trust-model always\n");
        let homedir = gnupg_dir.path().as_os_str().to_os_string();
        let import_args: Vec<OsString> = vec![
            "--batch".into(),
            "--no-tty".into(),
            "--homedir".into(),
            homedir.clone(),
            "--import".into(),
            key.as_os_str().to_os_string(),
        ];
        let import_envs = [
            ("GNUPGHOME", homedir.clone()),
            ("LC_ALL", OsString::from("C")),
        ];
        let import_out = ctx
            .run_command("gpg", &import_args, &import_envs, None, false)
            .await
            .map_err(|e| {
                if e.is_not_found() {
                    "commit signature verification requires 'gpg' in PATH (sync-git-verify-commit-signature = yes)".to_owned()
                } else {
                    format!("gpg key import failed: {}", e.format_message())
                }
            })?;
        if import_out.cancelled {
            return Err("cancelled".to_owned());
        }
        if !import_out.success {
            return Err(format!(
                "failed to import OpenPGP key '{}': {}",
                key.display(),
                import_out.concise_error()
            ));
        }
        envs.push(("GNUPGHOME", homedir));
        _temp_gnupg = Some(gnupg_dir);
    } else {
        _temp_gnupg = None;
    }

    let verify_out = ctx
        .run_command("git", &verify_args, &envs, None, false)
        .await
        .map_err(|e| format!("git verify-commit failed: {}", e.format_message()))?;
    if verify_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !verify_out.success {
        return Err(format!(
            "commit signature verification failed for '{target_ref}': {}",
            verify_out.concise_error()
        ));
    }
    Ok(())
}

pub(super) async fn run_git_with_retry(
    ctx: &SyncCtx,
    args: &[OsString],
    envs: &[(&str, OsString)],
    sync_user: Option<SyncUserSpec>,
    stage: &StageReporter,
    retry_delays: &[Duration],
    mut before_retry: impl FnMut(),
) -> Result<CmdOutput, String> {
    let total_attempts = retry_delays.len() + 1;
    let mut attempt = 0;
    loop {
        let out = ctx
            .run_command("git", args, envs, sync_user, false)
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

async fn git_full_rev(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Option<String> {
    git_stdout_trimmed(location, &["rev-parse", "HEAD"], ctx, sync_user).await
}

async fn git_short_rev(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Option<String> {
    git_stdout_trimmed(location, &["rev-parse", "--short", "HEAD"], ctx, sync_user).await
}

async fn git_stdout_trimmed(
    location: &Path,
    sub_args: &[&str],
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Option<String> {
    let args: Vec<OsString> = sub_args.iter().map(OsString::from).collect();
    let out = run_repo_git(location, &args, ctx, sync_user).await.ok()?;
    if !out.success {
        return None;
    }
    let trimmed = out.stdout.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

pub(super) async fn run_repo_git(
    location: &Path,
    sub_args: &[OsString],
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> Result<CmdOutput, String> {
    let mut args: Vec<OsString> = Vec::with_capacity(sub_args.len() + 4);
    args.extend(git_repo_prefix(location));
    args.extend_from_slice(sub_args);
    let envs = repo_git_envs(location);
    ctx.run_command("git", &args, &envs, sync_user, false)
        .await
        .map_err(|e| e.format_message())
}

fn short_hash(full: &str) -> &str {
    let end = full.len().min(10);
    &full[..end]
}
