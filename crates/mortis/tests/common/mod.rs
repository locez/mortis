//! Shared temp Portage, Git, and `mortis` binary runner fixtures for
//! black-box CLI integration tests.

#![allow(dead_code)]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

pub(crate) const BIN: &str = env!("CARGO_BIN_EXE_mortis");

/// Outer Portage ebuild environment variables stripped from test subprocesses
/// so `cargo test -p mortis` runs 100% hermetically inside `ebuild src_test`
/// on any architecture without needing `export -n` workarounds.
const PORTAGE_TEST_SCRUB_VARS: &[&str] = &[
    "ABI",
    "ACCEPT_KEYWORDS",
    "ACCEPT_LICENSE",
    "ACCEPT_PROPERTIES",
    "ACCEPT_RESTRICT",
    "ALLOW_TEST",
    "ARCH",
    "BINPKG_FORMAT",
    "BINPKG_GPG_VERIFY_GPG_HOME",
    "BROOT",
    "CBUILD",
    "CHOST",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "COLLISION_IGNORE",
    "CONFIG_PROTECT",
    "CONFIG_PROTECT_MASK",
    "DEFAULT_ABI",
    "DISTDIR",
    "EBUILD_DEFAULT_OPTS",
    "ELIBC",
    "EMERGE_DEFAULT_OPTS",
    "EPREFIX",
    "EROOT",
    "ESYSROOT",
    "FEATURES",
    "GENTOO_MIRRORS",
    "GNUMAKEFLAGS",
    "INSTALL_MASK",
    "KERNEL",
    "MAKEFLAGS",
    "MAKEOPTS",
    "MFLAGS",
    "MORTIS_NO_HOOKS",
    "MULTILIB_ABIS",
    "NO_COLOR",
    "NOCOLOR",
    "NOCONFMEM",
    "PKG_INSTALL_MASK",
    "PKGDIR",
    "PORTDIR",
    "PORTDIR_OVERLAY",
    "ROOT",
    "SYSROOT",
    "USE",
    "USERLAND",
];

/// Strips ambient outer Portage / build / color env vars from `cmd` before
/// applying test-specific `.env(...)` overrides.
pub(crate) fn scrub_portage_env(cmd: &mut Command) {
    for var in PORTAGE_TEST_SCRUB_VARS {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars_os() {
        let bytes = k.as_bytes();
        if bytes.starts_with(b"PORTAGE_") || bytes.starts_with(b"SANDBOX_") {
            cmd.env_remove(&k);
        }
    }
}

/// Ensures `cat` is listed in `<repo_dir>/profiles/categories` so Portage-aligned
/// category filtering includes packages written into synthetic test repos.
pub(crate) fn ensure_repo_category(repo_dir: &Path, cat: &str) {
    let path = repo_dir.join("profiles/categories");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    if existing.lines().any(|line| line.trim() == cat) {
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(cat);
    updated.push('\n');
    fs::write(&path, updated).unwrap();
}

pub(crate) struct CliFixture {
    pub(crate) dir: PathBuf,
    pub(crate) repo_dir: PathBuf,
}

impl CliFixture {
    fn alloc_dir(prefix: &str, tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-{prefix}-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/db/pkg")).unwrap();
        fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
        dir
    }

    /// Creates a complete Portage root + synthetic `test` md5-cache repo.
    pub(crate) fn with_portage(prefix: &str, tag: &str) -> Self {
        let dir = Self::alloc_dir(prefix, tag);
        let repo_dir = dir.join("repo");
        let fx = Self { dir, repo_dir };
        fx.init_repo();
        fx.init_portage_config("");
        fx
    }

    /// Creates a bare root with `etc/portage/repos.conf` (for `sync` CLI tests).
    pub(crate) fn bare_sync(tag: &str) -> Self {
        let dir = Self::alloc_dir("v04-sync", tag);
        fs::create_dir_all(dir.join("etc/portage/repos.conf")).unwrap();
        let repo_dir = dir.join("repo");
        Self { dir, repo_dir }
    }

    /// Creates a root with a repo on disk but NO `/etc/portage/make.profile`.
    pub(crate) fn cold_start(tag: &str) -> Self {
        let dir = Self::alloc_dir("v04-cold", tag);
        let repo_dir = dir.join("repo");
        let fx = Self { dir, repo_dir };
        fx.init_repo();
        fx
    }

    pub(crate) fn init_repo(&self) {
        fs::create_dir_all(self.repo_dir.join("metadata/md5-cache")).unwrap();
        fs::create_dir_all(self.repo_dir.join("profiles")).unwrap();
        fs::write(self.repo_dir.join("metadata/layout.conf"), "masters =\n").unwrap();
        fs::write(self.repo_dir.join("profiles/repo_name"), "test\n").unwrap();
        fs::write(self.repo_dir.join("profiles/arch.list"), "amd64\n").unwrap();
        fs::write(
            self.repo_dir.join("profiles/categories"),
            "app-misc\ndev-libs\n",
        )
        .unwrap();
        fs::write(
            self.repo_dir.join("profiles/license_groups"),
            "FREE MIT GPL-2\nEULA PROPRIETARY\n",
        )
        .unwrap();
    }

    pub(crate) fn init_profile(&self, emerge_default_opts: &str) {
        let profile = self.dir.join("etc/portage/make.profile");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("eapi"), "8\n").unwrap();
        fs::write(
            profile.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\nUSE=\"\"\n",
        )
        .unwrap();
        self.write_make_conf(emerge_default_opts);
    }

    pub(crate) fn init_portage_config(&self, emerge_default_opts: &str) {
        self.init_profile(emerge_default_opts);
        self.write_repos_conf(&format!(
            "[DEFAULT]\nmain-repo = test\n\n[test]\nlocation = {}\n",
            self.repo_dir.display()
        ));
    }

    pub(crate) fn write_make_conf(&self, emerge_default_opts: &str) {
        let mut text = String::from("ACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"@FREE\"\n");
        if !emerge_default_opts.is_empty() {
            text.push_str(&format!("EMERGE_DEFAULT_OPTS=\"{emerge_default_opts}\"\n"));
        }
        fs::create_dir_all(self.dir.join("etc/portage")).unwrap();
        fs::write(self.dir.join("etc/portage/make.conf"), text).unwrap();
    }

    pub(crate) fn write_repos_conf(&self, body: &str) {
        let dir = self.dir.join("etc/portage/repos.conf");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("test.conf"), body).unwrap();
    }

    pub(crate) fn add_pkg(
        &self,
        cat: &str,
        pf: &str,
        keywords: &str,
        license: &str,
        iuse: &str,
        rdepend: &str,
    ) {
        ensure_repo_category(&self.repo_dir, cat);
        let dir = self.repo_dir.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        let content = format!(
            "DEFINED_PHASES=-\nEAPI=8\nIUSE={iuse}\nKEYWORDS={keywords}\nLICENSE={license}\nRDEPEND={rdepend}\nSLOT=0\n_md5_=00000000000000000000000000000000\n"
        );
        fs::write(dir.join(pf), content).unwrap();
    }

    pub(crate) fn write_world(&self, content: &str) {
        let dir = self.dir.join("var/lib/portage");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("world"), content).unwrap();
    }

    pub(crate) fn add_vdb_pkg(&self, cat: &str, pf: &str) -> PathBuf {
        let vdb_pkg = self.dir.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&vdb_pkg).unwrap();
        fs::write(vdb_pkg.join("SLOT"), "0\n").unwrap();
        fs::write(vdb_pkg.join("EAPI"), "8\n").unwrap();
        fs::write(vdb_pkg.join("DEFINED_PHASES"), "-\n").unwrap();
        fs::write(vdb_pkg.join("CONTENTS"), "").unwrap();
        fs::write(vdb_pkg.join("repository"), "test\n").unwrap();
        vdb_pkg
    }

    pub(crate) fn write_script(&self, rel: &str, body: &str) -> PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    pub(crate) fn write_hook_conf(&self, filename: &str, body: &str) -> PathBuf {
        let dir = self.dir.join("etc/mortis/hooks.d");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(filename);
        fs::write(&path, body).unwrap();
        path
    }

    pub(crate) fn write_postsync(&self, name: &str, body: &str) -> PathBuf {
        self.write_script(&format!("etc/portage/repo.postsync.d/{name}"), body)
    }

    pub(crate) fn init_bare_git_repo(&self, name: &str) -> (String, PathBuf) {
        let bare = self.dir.join("upstream").join(format!("{name}.git"));
        let work = self.dir.join("work").join(name);
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();

        run_git(&bare, &["init", "--bare", "-b", "main"]);
        run_git(&work, &["init", "-b", "main"]);
        run_git(&work, &["config", "user.name", "Mortis Test"]);
        run_git(&work, &["config", "user.email", "test@example.invalid"]);
        run_git(&work, &["config", "commit.gpgsign", "false"]);

        fs::create_dir_all(work.join("metadata/md5-cache/app-misc")).unwrap();
        fs::create_dir_all(work.join("profiles")).unwrap();
        fs::write(work.join("metadata/layout.conf"), "masters =\n").unwrap();
        fs::write(work.join("profiles/repo_name"), format!("{name}\n")).unwrap();
        fs::write(work.join("profiles/arch.list"), "amd64\n").unwrap();
        fs::write(work.join("profiles/categories"), "app-misc\n").unwrap();
        fs::write(work.join("profiles/license_groups"), "FREE MIT\n").unwrap();
        fs::write(
            work.join("metadata/md5-cache/app-misc/ok-1.0"),
            "DEFINED_PHASES=-\nEAPI=8\nIUSE=\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND=\nSLOT=0\n_md5_=00000000000000000000000000000000\n",
        )
        .unwrap();

        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "initial"]);
        let uri = format!("file://{}", bare.display());
        run_git(&work, &["remote", "add", "origin", &uri]);
        run_git(&work, &["push", "-u", "origin", "main"]);
        (uri, work)
    }

    pub(crate) fn root_str(&self) -> &str {
        self.dir.to_str().unwrap()
    }

    pub(crate) fn run(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(BIN);
        scrub_portage_env(&mut cmd);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("mortis binary failed to execute")
    }

    pub(crate) fn run_rooted(
        &self,
        subcmd: &str,
        rest: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Output {
        let root = self.root_str();
        let mut argv = Vec::with_capacity(rest.len() + 5);
        argv.push(subcmd);
        argv.extend_from_slice(&["--config-root", root, "--root", root]);
        argv.extend_from_slice(rest);
        self.run(&argv, extra_env)
    }
}

impl Drop for CliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn parse_single_json(stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    serde_json::from_str::<Value>(text.trim()).unwrap_or_else(|e| {
        panic!("expected strictly ONE valid JSON document, got error {e}:\n{text}")
    })
}

fn run_git(cwd: &Path, args: &[&str]) {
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
}
