//! Black-box CLI hardening tests for `mortis sync`:
//! - `emerge.log` receives `=== Sync completed for <repo>` on live syncs only
//! - `volatile = yes` shallow repos preserve local unpushed commits
//! - failed signature verification on fresh clone removes `&repo.location`

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use common::{CliFixture, parse_single_json};

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("git failed to spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn cli_sync_writes_emerge_log_on_live_run_and_skips_dry_run() {
    let fx = CliFixture::bare_sync("emerge-log");
    let (uri, _) = fx.init_bare_git_repo("alpha");
    let loc = fx.dir.join("repos/alpha");
    let emerge_log = fx.dir.join("var/log/emerge.log");

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = alpha\n\n\
         [alpha]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
        loc.display()
    ));

    // Dry-run must NEVER create or append to emerge.log.
    let dry = fx.run_rooted("sync", &["--dry-run", "--json"], &[]);
    assert_eq!(dry.status.code(), Some(0));
    assert!(
        !emerge_log.exists(),
        "dry-run sync must not write emerge.log"
    );

    // Live sync records `=== Sync completed for alpha` in emerge.log.
    let live = fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(
        live.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&live.stderr)
    );
    let doc = parse_single_json(&live.stdout);
    assert_eq!(doc["repos"][0]["status"], "updated");
    let text = fs::read_to_string(&emerge_log).expect("emerge.log should exist after live sync");
    assert!(
        text.contains("=== Sync completed for alpha"),
        "expected Portage sync completion entry in emerge.log:\n{text}"
    );
}

#[test]
fn cli_sync_volatile_shallow_preserves_local_commits_and_cleans_unverified_clone() {
    let fx = CliFixture::bare_sync("hardening-cli");
    let (uri, work) = fx.init_bare_git_repo("vol");
    let loc = fx.dir.join("repos/vol");

    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = vol\n\n\
         [vol]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
         volatile = yes\nclone-depth = 1\nsync-depth = 1\n",
        loc.display()
    ));

    // 1. Initial shallow clone succeeds.
    let r1 = fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(r1.status.code(), Some(0));

    // 2. User commits a local change on top of shallow repo; upstream also advances.
    fs::write(loc.join("my-local.txt"), "keep-me\n").unwrap();
    git_ok(&loc, &["add", "my-local.txt"]);
    git_ok(
        &loc,
        &[
            "-c",
            "user.name=Dev",
            "-c",
            "user.email=dev@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "local commit",
        ],
    );
    let local_sha = git_ok(&loc, &["rev-parse", "HEAD"]);

    fs::write(work.join("upstream-1.txt"), "1\n").unwrap();
    git_ok(&work, &["add", "upstream-1.txt"]);
    git_ok(&work, &["commit", "-m", "u1"]);
    fs::write(work.join("upstream-2.txt"), "2\n").unwrap();
    git_ok(&work, &["add", "upstream-2.txt"]);
    git_ok(&work, &["commit", "-m", "u2"]);
    git_ok(&work, &["push", "origin", "main"]);

    let r2 = fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(r2.status.code(), Some(1));
    let doc2 = parse_single_json(&r2.stdout);
    assert_eq!(doc2["repos"][0]["status"], "failed");
    assert_eq!(
        git_ok(&loc, &["rev-parse", "HEAD"]),
        local_sha,
        "local unpushed commit must be preserved"
    );
    assert_eq!(
        fs::read_to_string(loc.join("my-local.txt")).unwrap(),
        "keep-me\n"
    );

    // 3. Fresh clone with signature verification failure leaves zero files on disk.
    let unverified_loc = fx.dir.join("repos/unverified");
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = unverified\n\n\
         [unverified]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n\
         sync-git-verify-commit-signature = yes\n",
        unverified_loc.display()
    ));
    let r3 = fx.run_rooted("sync", &["--json"], &[]);
    assert_eq!(r3.status.code(), Some(1));
    assert!(
        !unverified_loc.exists(),
        "failed signature fresh clone must not remain on disk"
    );
}

#[test]
fn cli_sync_honors_portage_repositories_env_var() {
    let fx = CliFixture::bare_sync("portage-repositories-env");
    let (uri, _) = fx.init_bare_git_repo("envrepo");
    let loc = fx.dir.join("repos/envrepo");

    // Deliberately omit `/etc/portage/repos.conf` and supply repo exclusively via
    // `PORTAGE_REPOSITORIES`.
    let env_conf = format!(
        "[DEFAULT]\nmain-repo = envrepo\n\n\
         [envrepo]\nlocation = {}\nsync-type = git\nsync-uri = {uri}\n",
        loc.display()
    );
    let out = fx.run_rooted(
        "sync",
        &["--json"],
        &[("PORTAGE_REPOSITORIES", env_conf.as_str())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_single_json(&out.stdout);
    assert_eq!(doc["repos"][0]["repo"], "envrepo");
    assert_eq!(doc["repos"][0]["status"], "updated");
    assert!(loc.join(".git").is_dir());
}

#[test]
fn e1_03_git_dir_cannot_bypass_verify_commit_or_corrupt_other_repo() {
    use std::os::unix::fs::PermissionsExt;

    // Skip gracefully if `gpg` is absent on the host.
    if !Command::new("gpg")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return;
    }

    let fx = CliFixture::bare_sync("e1-03-git-dir-bypass");
    let gnupg = fx.dir.join("gnupg");
    fs::create_dir_all(&gnupg).unwrap();
    fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700)).unwrap();

    // Generate a throwaway OpenPGP keypair and export the public key.
    let gen_out = Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--homedir",
            gnupg.to_str().unwrap(),
            "--passphrase",
            "",
            "--quick-generate-key",
            "Mortis E103 <e103@example.invalid>",
            "default",
            "default",
            "never",
        ])
        .env("GNUPGHOME", &gnupg)
        .output()
        .unwrap();
    assert!(
        gen_out.status.success(),
        "gpg keygen failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let pubkey_out = Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--homedir",
            gnupg.to_str().unwrap(),
            "--armor",
            "--export",
            "e103@example.invalid",
        ])
        .env("GNUPGHOME", &gnupg)
        .output()
        .unwrap();
    assert!(pubkey_out.status.success());
    let key_file = fx.dir.join("release.asc");
    fs::write(&key_file, &pubkey_out.stdout).unwrap();

    // Create a validly signed repo (`signed_repo`) and an unsigned repo (`unsigned`).
    let (_, signed_work) = fx.init_bare_git_repo("signed");
    fs::write(signed_work.join("precious.txt"), "do-not-delete\n").unwrap();
    let sign_commit = Command::new("git")
        .args([
            "-c",
            "user.name=Mortis E103",
            "-c",
            "user.email=e103@example.invalid",
            "commit",
            "--allow-empty",
            "-S",
            "-m",
            "signed tip",
        ])
        .current_dir(&signed_work)
        .env("GNUPGHOME", &gnupg)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        sign_commit.status.success(),
        "signed commit failed: {}",
        String::from_utf8_lossy(&sign_commit.stderr)
    );

    let (unsigned_uri, _) = fx.init_bare_git_repo("unsigned");
    let unsigned_loc = fx.dir.join("repos/unsigned");
    fx.write_repos_conf(&format!(
        "[DEFAULT]\nmain-repo = unsigned\n\n\
         [unsigned]\nlocation = {}\nsync-type = git\nsync-uri = {unsigned_uri}\n\
         volatile = no\nsync-git-verify-commit-signature = yes\n\
         sync-openpgp-key-path = {}\n",
        unsigned_loc.display(),
        key_file.display(),
    ));

    // Poison GIT_DIR / GIT_WORK_TREE with `signed_work` (whose HEAD IS validly signed)
    // AND inject GIT_CONFIG_COUNT trying to hijack gpg.program + core.autocrlf!
    let signed_git_dir = signed_work.join(".git");
    let out = fx.run_rooted(
        "sync",
        &["--json"],
        &[
            ("GIT_DIR", signed_git_dir.to_str().unwrap()),
            ("GIT_WORK_TREE", signed_work.to_str().unwrap()),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "gpg.program"),
            ("GIT_CONFIG_VALUE_0", "/bin/true"),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "GIT_DIR / GIT_CONFIG_COUNT must NOT bypass verify-commit!\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_single_json(&out.stdout);
    assert_eq!(doc["repos"][0]["status"], "failed");
    assert!(
        !unsigned_loc.exists(),
        "unverified clone must not remain on disk"
    );
    // Also prove untracked file in `signed_work` was NEVER touched/cleaned!
    assert_eq!(
        fs::read_to_string(signed_work.join("precious.txt")).unwrap(),
        "do-not-delete\n",
        "ambient GIT_DIR/GIT_WORK_TREE must never corrupt another repo"
    );
}
