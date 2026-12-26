//! Native `sync-type = git` synchronization backend: initial clones,
//! incremental fast-forward updates (with clean shallow-graft fallback),
//! `sync-user` privilege dropping, and OpenPGP commit signature verification.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use mortis_plan::RepoSyncStatus;
use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::proc::{SyncCtx, SyncUserSpec, TempDirGuard, resolve_effective_sync_user};

/// Default Gentoo release OpenPGP keyring path checked when
/// `sync-openpgp-key-path` is not explicitly set.
pub(crate) const DEFAULT_GENTOO_OPENPGP_KEY: &str = "/usr/share/openpgp-keys/gentoo-release.asc";

/// Builds arguments for `git clone` (pure & testable).
pub(crate) fn build_git_clone_args(repo: &RepoConfig, uri: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["clone".into()];
    if let Some(depth) = repo.clone_depth.or(repo.sync_depth).filter(|&d| d > 0) {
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

/// Builds arguments for incremental `git -C <location> fetch ... origin`
/// (pure & testable).
pub(crate) fn build_git_fetch_args(repo: &RepoConfig) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "-C".into(),
        repo.location.as_os_str().to_os_string(),
        "fetch".into(),
    ];
    if let Some(depth) = repo.sync_depth.filter(|&d| d > 0) {
        args.push("--depth".into());
        args.push(depth.to_string().into());
    }
    for opt in &repo.sync_git_pull_extra_opts {
        args.push(opt.into());
    }
    args.push("origin".into());
    args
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

    let is_existing = repo.location.join(".git").exists();
    let outcome = if is_existing {
        update_existing_repo(repo, ctx, sync_user, stage).await
    } else {
        clone_fresh_repo(repo, uri, ctx, sync_user, stage).await
    };

    if outcome.status == RepoSyncStatus::Failed || ctx.procs.is_cancelled() {
        return outcome;
    }

    if repo.sync_git_verify_commit_signature == Some(true) {
        stage.set("verifying signature");
        if let Err(err) = verify_head_signature(repo, ctx).await {
            return BackendOutcome::failed(err);
        }
    }

    outcome
}

async fn clone_fresh_repo(
    repo: &RepoConfig,
    uri: &str,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let mut created_target = false;
    if !repo.location.exists() {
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
            if let Err(e) = fs::create_dir(&repo.location) {
                return BackendOutcome::failed(format!(
                    "cannot create repository directory {}: {e}",
                    repo.location.display()
                ));
            }
            if let Err(e) = std::os::unix::fs::chown(&repo.location, Some(user.uid), Some(user.gid))
            {
                let _ = fs::remove_dir(&repo.location);
                return BackendOutcome::failed(format!(
                    "cannot set ownership on {}: {e}",
                    repo.location.display()
                ));
            }
            created_target = true;
        }
    }

    stage.set("cloning");
    let args = build_git_clone_args(repo, uri);
    let out = match run_git(ctx, &args, sync_user).await {
        Ok(o) => o,
        Err(err) => {
            if created_target {
                let _ = fs::remove_dir(&repo.location);
            }
            return BackendOutcome::failed(err);
        }
    };
    if out.cancelled {
        if created_target {
            let _ = fs::remove_dir(&repo.location);
        }
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !out.success {
        if created_target {
            let _ = fs::remove_dir(&repo.location);
        }
        return BackendOutcome::failed(format!("git clone failed: {}", out.concise_error()));
    }

    let detail = match git_short_rev(&repo.location, ctx, sync_user).await {
        Some(rev) => format!("cloned @ {rev}"),
        None => "cloned".to_owned(),
    };
    BackendOutcome::native(RepoSyncStatus::Updated, Some(detail))
}

async fn update_existing_repo(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let old_rev = git_full_rev(&repo.location, ctx, sync_user).await;
    let old_short = old_rev.as_deref().map(short_hash);

    stage.set("fetching");
    let fetch_args = build_git_fetch_args(repo);
    let fetch_out = match run_git(ctx, &fetch_args, sync_user).await {
        Ok(o) => o,
        Err(err) => return BackendOutcome::failed(err),
    };
    if fetch_out.cancelled {
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !fetch_out.success {
        return BackendOutcome::failed(format!("git fetch failed: {}", fetch_out.concise_error()));
    }

    let upstream = resolve_upstream_ref(&repo.location, ctx, sync_user).await;

    stage.set("updating");
    let merge_args: Vec<OsString> = vec![
        "-C".into(),
        repo.location.as_os_str().to_os_string(),
        "merge".into(),
        "--ff-only".into(),
        upstream.clone().into(),
    ];
    let merge_out = match run_git(ctx, &merge_args, sync_user).await {
        Ok(o) => o,
        Err(err) => return BackendOutcome::failed(err),
    };
    if merge_out.cancelled {
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !merge_out.success {
        // Shallow clones (`--depth N`) often produce disjoint grafted histories
        // on subsequent shallow fetches where `merge --ff-only` cannot connect
        // commits; detached HEAD clones likewise cannot fast-forward a branch.
        // Fall back to `git reset --hard <upstream>` ONLY when the repository
        // is shallow or detached AND the working tree has no local edits.
        if can_safe_reset_shallow_or_detached(&repo.location, ctx, sync_user).await {
            let reset_args: Vec<OsString> = vec![
                "-C".into(),
                repo.location.as_os_str().to_os_string(),
                "reset".into(),
                "--hard".into(),
                upstream.into(),
            ];
            let reset_out = match run_git(ctx, &reset_args, sync_user).await {
                Ok(o) => o,
                Err(err) => return BackendOutcome::failed(err),
            };
            if reset_out.cancelled {
                return BackendOutcome::failed("cancelled".to_owned());
            }
            if !reset_out.success {
                return BackendOutcome::failed(format!(
                    "git reset --hard failed: {}",
                    reset_out.concise_error()
                ));
            }
        } else {
            return BackendOutcome::failed(format!(
                "git merge --ff-only failed: {}",
                merge_out.concise_error()
            ));
        }
    }

    let new_rev = git_full_rev(&repo.location, ctx, sync_user).await;
    let new_short = new_rev.as_deref().map(short_hash);

    if old_rev.is_some() && old_rev == new_rev {
        let msg = new_short.map(|r| format!("up to date @ {r}"));
        BackendOutcome::native(RepoSyncStatus::UpToDate, msg)
    } else {
        let msg = match (old_short, new_short) {
            (Some(old), Some(new)) => Some(format!("{old}..{new}")),
            (None, Some(new)) => Some(format!("updated @ {new}")),
            _ => Some("updated".to_owned()),
        };
        BackendOutcome::native(RepoSyncStatus::Updated, msg)
    }
}

async fn resolve_upstream_ref(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> String {
    if let Some(u) = git_stdout_trimmed(
        location,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        ctx,
        sync_user,
    )
    .await
    {
        return u;
    }
    if let Some(sym) = git_stdout_trimmed(
        location,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
        ctx,
        sync_user,
    )
    .await
    {
        return sym.strip_prefix("refs/remotes/").unwrap_or(&sym).to_owned();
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
        return format!("origin/{branch}");
    }
    "FETCH_HEAD".to_owned()
}

async fn can_safe_reset_shallow_or_detached(
    location: &Path,
    ctx: &SyncCtx,
    sync_user: Option<SyncUserSpec>,
) -> bool {
    let is_shallow = git_stdout_trimmed(
        location,
        &["rev-parse", "--is-shallow-repository"],
        ctx,
        sync_user,
    )
    .await
    .is_some_and(|v| v == "true");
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
    let status_args: Vec<OsString> = vec![
        "-C".into(),
        location.as_os_str().to_os_string(),
        "status".into(),
        "--porcelain".into(),
    ];
    match run_git(ctx, &status_args, sync_user).await {
        Ok(out) => out.success && out.stdout.trim().is_empty(),
        Err(_) => false,
    }
}

async fn verify_head_signature(repo: &RepoConfig, ctx: &SyncCtx) -> Result<(), String> {
    let key_path = resolve_openpgp_key_path(repo)?;
    let safe_dir_cfg = format!("safe.directory={}", repo.location.display());
    let verify_args: Vec<OsString> = vec![
        "-c".into(),
        safe_dir_cfg.into(),
        "-C".into(),
        repo.location.as_os_str().to_os_string(),
        "verify-commit".into(),
        "HEAD".into(),
    ];

    let _temp_gnupg: Option<TempDirGuard>;
    let mut envs: Vec<(&str, OsString)> = vec![("GIT_TERMINAL_PROMPT", "0".into())];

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
            "HEAD commit signature verification failed: {}",
            verify_out.concise_error()
        ));
    }
    Ok(())
}

fn resolve_openpgp_key_path(repo: &RepoConfig) -> Result<Option<PathBuf>, String> {
    if let Some(explicit) = &repo.sync_openpgp_key_path {
        if !explicit.is_file() {
            return Err(format!(
                "configured sync-openpgp-key-path does not exist: {}",
                explicit.display()
            ));
        }
        return Ok(Some(explicit.clone()));
    }
    let default_key = Path::new(DEFAULT_GENTOO_OPENPGP_KEY);
    if default_key.is_file() {
        return Ok(Some(default_key.to_path_buf()));
    }
    Ok(None)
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
    let mut args: Vec<OsString> = Vec::with_capacity(sub_args.len() + 2);
    args.push("-C".into());
    args.push(location.as_os_str().to_os_string());
    for a in sub_args {
        args.push((*a).into());
    }
    let out = run_git(ctx, &args, sync_user).await.ok()?;
    if !out.success {
        return None;
    }
    let trimmed = out.stdout.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

async fn run_git(
    ctx: &SyncCtx,
    args: &[OsString],
    sync_user: Option<SyncUserSpec>,
) -> Result<super::proc::CmdOutput, String> {
    let envs = [
        ("GIT_TERMINAL_PROMPT", OsString::from("0")),
        ("LC_ALL", OsString::from("C")),
    ];
    ctx.run_command("git", args, &envs, sync_user, false)
        .await
        .map_err(|e| e.format_message())
}

fn short_hash(full: &str) -> &str {
    let end = full.len().min(10);
    &full[..end]
}
