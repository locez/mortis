//! Native `sync-type = git` synchronization backend matching Portage 3.0.83
//! `portage/sync/modules/git/git.py` & `portage/repository/config.py`:
//! Portage-default `--depth 1`, `volatile` convergence vs local-commit safety
//! (`reset --merge`), automatic remote URL sync, ownership-gated
//! `safe.directory` + pinned security config flags + `GIT_CEILING_DIRECTORIES`,
//! transient network retries, `sync-user` privilege dropping, and staged
//! pre-checkout OpenPGP commit signature verification.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, chown};
use std::path::Path;

use mortis_plan::RepoSyncStatus;
use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::git_fastpath::{
    GIT_RETRY_DELAYS, LsRemoteCheck, check_remote_tip_matches_head, is_valid_commit_sha,
    maintain_shallow_entries, parse_tracking_remote_ref, run_git_with_retry,
};
use super::git_verify::{
    discover_repo_filter_drivers, ensure_safe_root_git_repo, git_repo_prefix_for,
    push_git_security_flags, validate_git_operand, verify_commit_signature,
};
pub(super) use super::git_verify::{git_repo_prefix, repo_git_envs};
use super::proc::{
    CmdOutput, SyncCtx, SyncUserSpec, TempDirGuard, ToolEnv, portage_uid,
    resolve_effective_sync_user, resolve_repo_owner_sync_user,
};
use super::resolve_openpgp_key_path;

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

/// Builds hardened arguments for `git clone` into `dest` (pure & testable),
/// matching Portage's default `--depth 1` unless `clone-depth` is explicitly
/// `0` (kept strictly independent from `sync-depth` per Portage `git.py`),
/// and adding `--no-checkout` when signature verification is enabled.
pub(crate) fn build_git_clone_args(repo: &RepoConfig, uri: &str, dest: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::with_capacity(16);
    push_git_security_flags(&mut args);
    args.push("clone".into());
    if repo.sync_git_verify_commit_signature == Some(true)
        && !repo
            .sync_git_clone_extra_opts
            .iter()
            .any(|o| o == "--no-checkout" || o == "-n")
    {
        args.push("--no-checkout".into());
    }
    let depth = repo.clone_depth.unwrap_or(1);
    if depth > 0 {
        args.push("--depth".into());
        args.push(depth.to_string().into());
    }
    for opt in &repo.sync_git_clone_extra_opts {
        args.push(opt.into());
    }
    args.push("--".into());
    args.push(uri.into());
    args.push(dest.as_os_str().to_os_string());
    args
}

/// Builds hardened arguments for incremental `git fetch` (pure & testable),
/// matching modern Portage's depth semantics and neutralizing `filter_drivers`.
pub(crate) fn build_git_fetch_args(
    repo: &RepoConfig,
    remote: &str,
    is_shallow: bool,
    volatile: bool,
    sync_user: Option<&SyncUserSpec>,
    filter_drivers: &[String],
) -> Vec<OsString> {
    let mut args = git_repo_prefix_for(&repo.location, sync_user, filter_drivers);
    args.push("fetch".into());
    args.push("--upload-pack=git-upload-pack".into());
    let depth = effective_fetch_depth(repo, is_shallow, volatile);
    if depth > 0 {
        args.push("--depth".into());
        args.push(depth.to_string().into());
        args.push("--no-tags".into());
    }
    for opt in &repo.sync_git_pull_extra_opts {
        args.push(opt.into());
    }
    args.push("--".into());
    args.push(remote.into());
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
    if let Err(err) = validate_git_operand("sync-uri", uri) {
        return BackendOutcome::failed(err);
    }

    let sync_user = match resolve_effective_sync_user(repo.sync_user.as_deref()) {
        Ok(u) => u,
        Err(err) => return BackendOutcome::failed(err),
    };

    if repo.location.join(".git").exists() {
        update_existing_repo(repo, uri, ctx, sync_user.as_ref(), stage).await
    } else {
        clone_fresh_repo(repo, uri, ctx, sync_user.as_ref(), stage).await
    }
}

fn is_empty_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    fs::read_dir(path).is_ok_and(|mut rd| rd.next().is_none())
}

fn move_dir_contents(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    let rd = fs::read_dir(src_dir)
        .map_err(|e| format!("cannot read staged clone {}: {e}", src_dir.display()))?;
    let mut moved = Vec::new();
    for item in rd {
        let entry =
            item.map_err(|e| format!("cannot read staged entry in {}: {e}", src_dir.display()))?;
        let src = entry.path();
        let dst = dst_dir.join(entry.file_name());
        if let Err(e) = fs::rename(&src, &dst) {
            for (orig, placed) in moved.into_iter().rev() {
                let _ = fs::rename(placed, orig);
            }
            return Err(format!(
                "cannot move verified clone entry {} into {}: {e}",
                src.display(),
                dst_dir.display()
            ));
        }
        moved.push((src, dst));
    }
    Ok(())
}

async fn clone_fresh_repo(
    repo: &RepoConfig,
    uri: &str,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let verify_sig = repo.sync_git_verify_commit_signature == Some(true);
    if verify_sig && let Err(err) = resolve_openpgp_key_path(repo) {
        return BackendOutcome::failed(err);
    }

    let existed_before = repo.location.exists();
    let preexisting_empty_dir = existed_before && is_empty_dir(&repo.location);
    if !existed_before
        && let Some(parent) = repo.location.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return BackendOutcome::failed(format!(
            "cannot create parent directory {}: {e}",
            parent.display()
        ));
    }

    // Stage fresh clones in a sibling directory (for both missing locations
    // and pre-existing empty directories) and promote into `&repo.location`
    // only after clone + signature verification + checkout succeed so an
    // unverified/forged repository is never left live on disk AND a
    // pre-existing empty directory is never deleted on failure.
    let mut staging_guard = if (!existed_before || preexisting_empty_dir)
        && let Some(parent) = repo.location.parent()
        && !parent.as_os_str().is_empty()
    {
        let tag = TempDirGuard::sanitize_tag(&repo.name);
        match TempDirGuard::create_in_with_mode(parent, &format!("clone-{tag}"), 0o755) {
            Ok(guard) => {
                if let Some(user) = sync_user
                    && let Err(e) = guard.chown_for_sync_user(user)
                {
                    return BackendOutcome::failed(format!(
                        "cannot set ownership on staging directory {}: {e}",
                        guard.path().display()
                    ));
                }
                Some(guard)
            }
            Err(e) => {
                return BackendOutcome::failed(format!(
                    "cannot create clone staging directory under {}: {e}",
                    parent.display()
                ));
            }
        }
    } else {
        None
    };

    let mut created_target = false;
    if staging_guard.is_none()
        && !existed_before
        && let Some(user) = sync_user
    {
        if let Err(e) = prepare_owned_dir(&repo.location, user) {
            return BackendOutcome::failed(e);
        }
        created_target = true;
    }

    let dest_path = staging_guard
        .as_ref()
        .map_or_else(|| repo.location.clone(), |g| g.path().to_path_buf());
    let using_staging = staging_guard.is_some();

    stage.set("cloning");
    let args = build_git_clone_args(repo, uri, &dest_path);
    let clone_envs = [
        ("GIT_TERMINAL_PROMPT", OsString::from("0")),
        ("LC_ALL", OsString::from("C")),
    ];
    let cleanup_target = || {
        if !using_staging && (created_target || !existed_before) {
            let _ = fs::remove_dir_all(&repo.location);
        }
    };
    let out = match run_git_with_retry(
        ctx,
        &args,
        &clone_envs,
        sync_user,
        stage,
        &GIT_RETRY_DELAYS,
        || {
            if using_staging || created_target {
                let _ = fs::remove_dir_all(&dest_path);
                if let Some(user) = sync_user {
                    let _ = prepare_owned_dir(&dest_path, user);
                } else {
                    let _ = fs::create_dir(&dest_path);
                }
            } else if !existed_before && dest_path.exists() {
                let _ = fs::remove_dir_all(&dest_path);
            }
        },
    )
    .await
    {
        Ok(o) => o,
        Err(err) => {
            cleanup_target();
            return BackendOutcome::failed(err);
        }
    };
    if out.cancelled {
        cleanup_target();
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !out.success {
        cleanup_target();
        return BackendOutcome::failed(format!("git clone failed: {}", out.concise_error()));
    }

    if verify_sig {
        let filter_drivers = match discover_repo_filter_drivers(&dest_path, ctx, sync_user).await {
            Ok(d) => d,
            Err(err) => {
                cleanup_target();
                return BackendOutcome::failed(err);
            }
        };
        stage.set("verifying signature");
        let verified_oid = match verify_commit_signature(
            repo,
            &dest_path,
            "HEAD",
            &filter_drivers,
            ctx,
            sync_user,
        )
        .await
        {
            Ok(oid) => oid,
            Err(err) => {
                cleanup_target();
                return BackendOutcome::failed(err);
            }
        };
        stage.set("checking out");
        // `reset --hard <verified_oid>` pins the exact verified commit OID
        // without detaching HEAD (preserving the cloned branch and `@{u}`).
        let co_args: Vec<OsString> = vec!["reset".into(), "--hard".into(), verified_oid.into()];
        let rgit = RepoGit {
            location: &dest_path,
            filters: &filter_drivers,
            ctx,
            user: sync_user,
        };
        let co_out = match rgit.run(&co_args).await {
            Ok(o) => o,
            Err(err) => {
                cleanup_target();
                return BackendOutcome::failed(err);
            }
        };
        if co_out.cancelled {
            cleanup_target();
            return BackendOutcome::failed("cancelled".to_owned());
        }
        if !co_out.success {
            cleanup_target();
            return BackendOutcome::failed(format!(
                "git checkout failed: {}",
                co_out.concise_error()
            ));
        }
    }

    if let Some(ref mut guard) = staging_guard {
        if preexisting_empty_dir {
            if let Err(err) = move_dir_contents(guard.path(), &repo.location) {
                return BackendOutcome::failed(err);
            }
            // Leave `guard` armed to clean up the now-empty staging directory.
        } else {
            if let Err(e) = fs::rename(guard.path(), &repo.location) {
                return BackendOutcome::failed(format!(
                    "cannot move verified clone into {}: {e}",
                    repo.location.display()
                ));
            }
            guard.disarm();
        }
    }

    let detail = match (RepoGit {
        location: &repo.location,
        filters: &[],
        ctx,
        user: sync_user,
    })
    .stdout(&["rev-parse", "--short", "HEAD"])
    .await
    {
        Some(rev) => format!("cloned @ {rev}"),
        None => "cloned".to_owned(),
    };
    BackendOutcome::native(RepoSyncStatus::Updated, Some(detail))
}

fn prepare_owned_dir(location: &Path, user: &SyncUserSpec) -> Result<(), String> {
    fs::create_dir(location).map_err(|e| {
        format!(
            "cannot create repository directory {}: {e}",
            location.display()
        )
    })?;
    if let Err(e) = chown(location, Some(user.uid), Some(user.gid)) {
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
    sync_user: Option<&SyncUserSpec>,
    stage: &StageReporter,
) -> BackendOutcome {
    let owner_fallback = if sync_user.is_none() {
        resolve_repo_owner_sync_user(&repo.location)
    } else {
        None
    };
    let exec_user = sync_user.or(owner_fallback.as_ref());
    if let Err(err) = ensure_safe_root_git_repo(&repo.location, exec_user) {
        return BackendOutcome::failed(err);
    }
    let filter_drivers = match discover_repo_filter_drivers(&repo.location, ctx, exec_user).await {
        Ok(d) => d,
        Err(err) => return BackendOutcome::failed(err),
    };
    let rgit = RepoGit {
        location: &repo.location,
        filters: &filter_drivers,
        ctx,
        user: exec_user,
    };

    let volatile = effective_volatile(repo);
    let old_rev = rgit.stdout(&["rev-parse", "HEAD"]).await;
    let old_short = old_rev.as_deref().map(short_hash);

    let tracking_full_ref = rgit
        .stdout(&["rev-parse", "--symbolic-full-name", "@{u}"])
        .await;
    let (remote, tracking_remote_ref) = match tracking_full_ref
        .as_deref()
        .and_then(parse_tracking_remote_ref)
    {
        Some((remote, remote_ref)) => (remote, Some(remote_ref)),
        None => (resolve_fallback_remote_name(&rgit).await, None),
    };
    if let Err(err) = validate_git_operand("remote", &remote) {
        return BackendOutcome::failed(err);
    }
    if let Some(remote_ref) = tracking_remote_ref.as_deref()
        && let Err(err) = validate_git_operand("remote ref", remote_ref)
    {
        return BackendOutcome::failed(err);
    }

    // Snapshot the pre-fetch remote tracking tip BEFORE `git fetch` mutates
    // `refs/remotes/<remote>/*` so `volatile = yes` shallow repos can tell
    // disjoint upstream history (`old_head == old_remote_tip`) apart from local
    // unpushed commits (`old_head != old_remote_tip`).
    let pre_fetch_ref = match tracking_full_ref.as_deref() {
        Some(u) => Some(u.to_owned()),
        None => resolve_pre_fetch_remote_ref(&rgit, &remote).await,
    };
    let old_remote_tip = match pre_fetch_ref.as_deref() {
        Some(r) => rgit.stdout(&["rev-parse", "--verify", "--quiet", r]).await,
        None => None,
    };

    if !volatile {
        let current_url = rgit
            .stdout(&["ls-remote", "--get-url", "--", &remote])
            .await;
        if current_url.as_deref() != Some(uri) {
            let set_url_args: Vec<OsString> = vec![
                "remote".into(),
                "set-url".into(),
                "--".into(),
                remote.clone().into(),
                uri.into(),
            ];
            let out = match rgit.run(&set_url_args).await {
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
            exec_user,
            stage,
        )
        .await
        {
            Ok(LsRemoteCheck::MatchesHead) => {
                let converge_target = if repo.sync_git_verify_commit_signature == Some(true) {
                    stage.set("verifying signature");
                    match verify_commit_signature(
                        repo,
                        &repo.location,
                        "HEAD",
                        &filter_drivers,
                        ctx,
                        exec_user,
                    )
                    .await
                    {
                        Ok(oid) => oid,
                        Err(err) => return BackendOutcome::failed(err),
                    }
                } else {
                    "HEAD".to_owned()
                };
                let repaired = !volatile
                    && needs_managed_convergence(&rgit, old_sha, old_remote_tip.as_deref()).await;
                if repaired {
                    stage.set("updating");
                    if let Err(err) = converge_managed_repo(&rgit, &converge_target).await {
                        return BackendOutcome::failed(err);
                    }
                }
                let mut outcome = if repaired {
                    BackendOutcome::native(
                        RepoSyncStatus::Updated,
                        Some(match old_short {
                            Some(r) => format!("reset dirty working tree @ {r}"),
                            None => "reset dirty working tree".to_owned(),
                        }),
                    )
                } else {
                    BackendOutcome::native(
                        RepoSyncStatus::UpToDate,
                        old_short.map(|r| format!("up to date @ {r}")),
                    )
                };
                maintain_shallow_entries(repo, volatile, ctx, exec_user, stage, &mut outcome).await;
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

    let was_shallow = is_shallow_repo(&rgit).await;
    stage.set("fetching");
    let fetch_args = build_git_fetch_args(
        repo,
        &remote,
        was_shallow,
        volatile,
        exec_user,
        &filter_drivers,
    );
    let fetch_envs = repo_git_envs(&repo.location);
    let fetch_out = match run_git_with_retry(
        ctx,
        &fetch_args,
        &fetch_envs,
        exec_user,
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
        None => resolve_upstream_ref(&rgit, &remote).await,
    };
    if let Err(err) = validate_git_operand("upstream ref", &upstream) {
        return BackendOutcome::failed(err);
    }

    // Verify commit signature BEFORE mutating the working tree and pin the
    // returned commit OID so subsequent reset/merge cannot race on a mutable ref.
    let target_rev = if repo.sync_git_verify_commit_signature == Some(true) {
        stage.set("verifying signature");
        match verify_commit_signature(
            repo,
            &repo.location,
            &upstream,
            &filter_drivers,
            ctx,
            exec_user,
        )
        .await
        {
            Ok(oid) => oid,
            Err(err) => return BackendOutcome::failed(err),
        }
    } else {
        upstream
    };

    stage.set("updating");
    let update_res = if !volatile {
        converge_managed_repo(&rgit, &target_rev).await
    } else {
        update_volatile_repo(
            &rgit,
            &target_rev,
            old_rev.as_deref(),
            old_remote_tip.as_deref(),
        )
        .await
    };
    if let Err(err) = update_res {
        return BackendOutcome::failed(err);
    }

    let new_rev = rgit.stdout(&["rev-parse", "HEAD"]).await;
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
    maintain_shallow_entries(repo, volatile, ctx, exec_user, stage, &mut outcome).await;
    outcome
}

async fn needs_managed_convergence(
    rgit: &RepoGit<'_>,
    old_sha: &str,
    old_remote_tip: Option<&str>,
) -> bool {
    if let Some(tip) = old_remote_tip
        && !tip.eq_ignore_ascii_case(old_sha)
    {
        return true;
    }
    let head_branch = rgit.stdout(&["rev-parse", "--abbrev-ref", "HEAD"]).await;
    if head_branch.as_deref().is_none_or(|b| b == "HEAD") {
        return true;
    }
    let status_args: Vec<OsString> = vec!["status".into(), "--porcelain".into()];
    match rgit.run(&status_args).await {
        Ok(out) => !out.success || !out.stdout.trim().is_empty(),
        Err(_) => true,
    }
}

async fn converge_managed_repo(rgit: &RepoGit<'_>, upstream: &str) -> Result<(), String> {
    let clean_args: Vec<OsString> =
        vec!["clean".into(), "--force".into(), "-d".into(), "-x".into()];
    let clean_out = rgit.run(&clean_args).await?;
    if clean_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !clean_out.success {
        return Err(format!("git clean failed: {}", clean_out.concise_error()));
    }
    let reset_args: Vec<OsString> = vec!["reset".into(), "--hard".into(), upstream.into()];
    let reset_out = rgit.run(&reset_args).await?;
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

async fn update_volatile_repo(
    rgit: &RepoGit<'_>,
    upstream: &str,
    old_head: Option<&str>,
    old_remote_tip: Option<&str>,
) -> Result<(), String> {
    let merge_args: Vec<OsString> = vec![
        "merge".into(),
        "--ff-only".into(),
        "--".into(),
        upstream.into(),
    ];
    let merge_out = rgit.run(&merge_args).await?;
    if merge_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !merge_out.success {
        // Shallow clones (`--depth N`) often produce disjoint grafted histories
        // on subsequent shallow fetches where `merge --ff-only` cannot connect
        // commits; detached HEAD clones likewise cannot fast-forward a branch.
        // Fall back to `git reset --merge <upstream>` (matching Portage git.py)
        // ONLY when `old_head == old_remote_tip` (strictly zero unpushed local
        // commits!), the repo is shallow or detached, AND the working tree is
        // completely clean.
        let zero_local_commits = matches!(
            (old_head, old_remote_tip),
            (Some(head), Some(tip))
                if is_valid_commit_sha(head) && head.eq_ignore_ascii_case(tip)
        );
        if zero_local_commits && can_safe_reset_shallow_or_detached(rgit).await {
            return git_reset_merge(rgit, upstream).await;
        }
        if !zero_local_commits
            && let (Some(head), Some(tip)) = (old_head, old_remote_tip)
            && !head.eq_ignore_ascii_case(tip)
        {
            return Err(format!(
                "volatile repository has local unpushed commits diverging from '{upstream}' \
                 (preserving local commits; merge or rebase manually): {}",
                merge_out.concise_error()
            ));
        }
        return Err(format!(
            "git merge --ff-only failed: {}",
            merge_out.concise_error()
        ));
    }
    Ok(())
}

async fn git_reset_merge(rgit: &RepoGit<'_>, upstream: &str) -> Result<(), String> {
    let reset_args: Vec<OsString> = vec!["reset".into(), "--merge".into(), upstream.into()];
    let reset_out = rgit.run(&reset_args).await?;
    if reset_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !reset_out.success {
        return Err(format!(
            "git reset --merge failed: {}",
            reset_out.concise_error()
        ));
    }
    Ok(())
}

async fn resolve_fallback_remote_name(rgit: &RepoGit<'_>) -> String {
    if let Some(branch) = rgit.stdout(&["rev-parse", "--abbrev-ref", "HEAD"]).await
        && branch != "HEAD"
    {
        let key = format!("branch.{branch}.remote");
        if let Some(remote) = rgit.stdout(&["config", "--get", &key]).await {
            return remote;
        }
    }
    "origin".to_owned()
}

async fn resolve_pre_fetch_remote_ref(rgit: &RepoGit<'_>, remote: &str) -> Option<String> {
    let remote_head = format!("refs/remotes/{remote}/HEAD");
    if let Some(sym) = rgit
        .stdout(&["symbolic-ref", "--quiet", &remote_head])
        .await
    {
        return Some(sym);
    }
    if let Some(branch) = rgit.stdout(&["rev-parse", "--abbrev-ref", "HEAD"]).await
        && branch != "HEAD"
    {
        let candidate = format!("refs/remotes/{remote}/{branch}");
        if rgit
            .stdout(&["rev-parse", "--verify", "--quiet", &candidate])
            .await
            .is_some()
        {
            return Some(candidate);
        }
    }
    None
}

async fn resolve_upstream_ref(rgit: &RepoGit<'_>, remote: &str) -> String {
    if let Some(u) = rgit
        .stdout(&["rev-parse", "--symbolic-full-name", "@{u}"])
        .await
    {
        return u;
    }
    if let Some(r) = resolve_pre_fetch_remote_ref(rgit, remote).await {
        return r;
    }
    "FETCH_HEAD".to_owned()
}

async fn is_shallow_repo(rgit: &RepoGit<'_>) -> bool {
    rgit.stdout(&["rev-parse", "--is-shallow-repository"])
        .await
        .is_some_and(|v| v == "true")
}

async fn can_safe_reset_shallow_or_detached(rgit: &RepoGit<'_>) -> bool {
    let is_shallow = is_shallow_repo(rgit).await;
    let is_detached = rgit
        .stdout(&["rev-parse", "--abbrev-ref", "HEAD"])
        .await
        .is_some_and(|v| v == "HEAD");
    if !is_shallow && !is_detached {
        return false;
    }
    let status_args: Vec<OsString> = vec!["status".into(), "--porcelain".into()];
    match rgit.run(&status_args).await {
        Ok(out) => out.success && out.stdout.trim().is_empty(),
        Err(_) => false,
    }
}

struct RepoGit<'a> {
    location: &'a Path,
    filters: &'a [String],
    ctx: &'a SyncCtx,
    user: Option<&'a SyncUserSpec>,
}

impl RepoGit<'_> {
    async fn run(&self, sub_args: &[OsString]) -> Result<CmdOutput, String> {
        ensure_safe_root_git_repo(self.location, self.user)?;
        let mut args = git_repo_prefix_for(self.location, self.user, self.filters);
        args.extend_from_slice(sub_args);
        let envs = repo_git_envs(self.location);
        self.ctx
            .run_command("git", &args, &envs, self.user, ToolEnv::Git)
            .await
            .map_err(|e| e.format_message())
    }

    async fn stdout(&self, sub_args: &[&str]) -> Option<String> {
        let args: Vec<OsString> = sub_args.iter().map(OsString::from).collect();
        let out = self.run(&args).await.ok()?;
        if !out.success {
            return None;
        }
        let trimmed = out.stdout.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

pub(super) async fn run_repo_git(
    location: &Path,
    sub_args: &[OsString],
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
) -> Result<CmdOutput, String> {
    RepoGit {
        location,
        filters: &[],
        ctx,
        user: sync_user,
    }
    .run(sub_args)
    .await
}

fn short_hash(full: &str) -> &str {
    let end = full.len().min(10);
    &full[..end]
}
