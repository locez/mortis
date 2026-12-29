//! Portage probe: the [`PlanSource`] provider that runs the embedded
//! `probe.py` against the installed Portage API (`python3`) to resolve
//! emerge arguments into a [`FetchManifest`], and that registers landed
//! PKGDIR binpkgs in `$PKGDIR/Packages` through `bintree.inject()`.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use mortis_plan::{FetchManifest, PlanError, PlanSource};
use serde_json::Value;

/// The probe script (read-only Portage API client).
const SCRIPT: &str = include_str!("probe.py");

/// Portage environment overrides shared by every probe invocation.
#[derive(Debug, Clone, Default)]
pub(crate) struct PortageEnv {
    /// `PORTAGE_CONFIGROOT`.
    pub(crate) config_root: Option<PathBuf>,
    /// `DISTDIR`.
    pub(crate) distdir: Option<PathBuf>,
    /// `PKGDIR`.
    pub(crate) pkgdir: Option<PathBuf>,
    /// Extra environment (tests point `PORTAGE_OVERRIDE_EPREFIX` at fixtures).
    pub(crate) extra: Vec<(String, OsString)>,
}

impl PortageEnv {
    /// Runs `probe.py <mode> <args>` feeding `stdin`; returns its JSON stdout.
    fn run(&self, mode: &str, args: &[OsString], stdin: &[u8]) -> Result<Value, PlanError> {
        let source =
            |what: &str, e: &dyn std::fmt::Display| PlanError::Source(format!("{what}: {e}"));
        let mut cmd = Command::new("python3");
        cmd.arg("-c").arg(SCRIPT).arg(mode).args(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let overrides = [
            ("PORTAGE_CONFIGROOT", &self.config_root),
            ("DISTDIR", &self.distdir),
            ("PKGDIR", &self.pkgdir),
        ];
        for (var, value) in overrides {
            if let Some(value) = value {
                cmd.env(var, value);
            }
        }
        cmd.envs(self.extra.iter().map(|(k, v)| (k, v)));
        let mut child = cmd.spawn().map_err(|e| source("cannot run python3", &e))?;
        // The probe reads stdin to EOF before writing stdout: no deadlock.
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(stdin)
                .map_err(|e| source("probe stdin", &e))?;
        }
        let out = child.wait_with_output().map_err(|e| source("probe", &e))?;
        let json: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| source(&format!("probe ({}) printed no JSON", out.status), &e))?;
        match json.get("error") {
            Some(err) => Err(PlanError::Source(describe(err))),
            None if out.status.success() => Ok(json),
            None => Err(PlanError::Source(format!("probe failed ({})", out.status))),
        }
    }

    /// Registers binpkgs landed under PKGDIR in `$PKGDIR/Packages`, the
    /// way emerge does after its own fetch; forwards `emerge_args` so
    /// root/config-root flags passed there apply identically. Returns
    /// `(path, reason)` for each package Portage rejected.
    pub(crate) fn inject(
        &self,
        emerge_args: &[OsString],
        entries: &[(String, PathBuf)],
    ) -> Result<Vec<(PathBuf, String)>, PlanError> {
        let input: Vec<Value> = entries
            .iter()
            .map(|(cpv, path)| serde_json::json!({"cpv": cpv, "path": path}))
            .collect();
        let out = self.run(
            "inject",
            emerge_args,
            Value::from(input).to_string().as_bytes(),
        )?;
        let results = out["injected"].as_array().cloned().unwrap_or_default();
        Ok(results
            .into_iter()
            .filter(|r| r["ok"] != Value::Bool(true))
            .map(|r| {
                let path = PathBuf::from(r["path"].as_str().unwrap_or_default());
                (
                    path,
                    r["detail"].as_str().unwrap_or("rejected").trim().to_owned(),
                )
            })
            .collect())
    }
}

/// Renders the probe's structured `{"kind","message","detail"}` error.
fn describe(err: &Value) -> String {
    let field = |k: &str| err[k].as_str().unwrap_or_default().trim();
    let mut text = format!("portage {}: {}", field("kind"), field("message"));
    if !field("detail").is_empty() {
        text.push('\n');
        text.push_str(field("detail"));
    }
    text
}

/// Resolves emerge arguments through Portage.
#[derive(Debug, Clone)]
pub(crate) struct PortageProbe {
    /// Environment overrides.
    pub(crate) env: PortageEnv,
    /// emerge arguments (atoms, sets, `-uDN`, `-G`, ...).
    pub(crate) args: Vec<OsString>,
}

impl PlanSource for PortageProbe {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        let json = self.env.run("plan", &self.args, b"")?;
        FetchManifest::from_json(&json.to_string())
    }
}

#[cfg(test)]
mod tests {
    //! Runs the real probe against a self-contained Portage fixture
    //! (`tests/fixtures/portage`, EPREFIX-relocated); skipped when the
    //! host has no Portage Python API.
    use std::fs;
    use std::path::Path;

    use mortis_plan::SignaturePolicy;

    use super::*;

    /// A temporary EPREFIX holding a copy of the fixture tree.
    struct Prefix(PathBuf);

    impl Drop for Prefix {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let dest = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &dest);
            } else {
                fs::copy(entry.path(), dest).unwrap();
            }
        }
    }

    /// Builds the prefix, or `None` when Portage is unavailable.
    fn prefix(name: &str, binrepos: bool) -> Option<Prefix> {
        let has_portage = Command::new("python3")
            .args(["-c", "import portage"])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !has_portage {
            eprintln!("skipping: python3 cannot import portage");
            return None;
        }
        let root = std::env::temp_dir().join(format!("mortis-probe-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
        copy_tree(&fixture, &root);
        let config = root.join("usr/share/portage/config");
        fs::create_dir_all(&config).unwrap();
        for f in ["make.globals", "sets", "binrepos.conf"] {
            std::os::unix::fs::symlink(
                Path::new("/usr/share/portage/config").join(f),
                config.join(f),
            )
            .unwrap();
        }
        let etc = root.join("etc/portage");
        fs::create_dir_all(etc.join("repos.conf")).unwrap();
        let repos = format!(
            "[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}/repo\n",
            root.display()
        );
        fs::write(etc.join("repos.conf/test.conf"), repos).unwrap();
        if binrepos {
            let conf = format!(
                "[testbin]\nsync-uri = file://{}/binhost\npriority = 5\n",
                root.display()
            );
            fs::write(etc.join("binrepos.conf"), conf).unwrap();
        }
        Some(Prefix(root))
    }

    fn probe(
        prefix: &Prefix,
        args: &[&str],
        extra: &[(&str, String)],
    ) -> Result<FetchManifest, PlanError> {
        let mut env = PortageEnv::default();
        env.extra
            .push(("PORTAGE_OVERRIDE_EPREFIX".into(), prefix.0.clone().into()));
        env.extra
            .extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.into())));
        PortageProbe {
            env,
            args: args.iter().map(OsString::from).collect(),
        }
        .load()
    }

    #[test]
    fn distfiles_follow_portage_fetch_semantics() {
        let Some(p) = prefix("distfiles", false) else {
            return;
        };
        let m = probe(&p, &["-1", "app-misc/alpha"], &[]).unwrap();
        assert_eq!(m.settings.distdir, p.0.join("var/cache/distfiles"));
        // /etc/portage/mirrors `local` is separate from GENTOO_MIRRORS; filesystem mirrors dropped.
        assert_eq!(m.settings.local_mirrors, ["https://local.example/mirror"]);
        assert_eq!(m.settings.mirrors, ["https://mirror.example/gentoo"]);
        let names: Vec<_> = m.distfiles.iter().map(|d| d.filename.as_str()).collect();
        // USE=-doc drops alpha-doc; the live ebuild contributes nothing.
        assert_eq!(
            names,
            [
                "alpha-1.0.tar.gz",
                "alpha-data-1.0.bin",
                "beta-2.0.zip",
                "beta-free-2.0.tar.gz",
                "common-1.tar.gz",
                "gamma-1.0.tar.gz"
            ]
        );
        let get = |n: &str| m.distfiles.iter().find(|d| d.filename == n).unwrap();
        // fetch() tries primary URIs in reverse SRC_URI order.
        assert_eq!(
            get("alpha-1.0.tar.gz").uris,
            [
                "https://b.example/alpha-1.0.tar.gz",
                "https://a.example/alpha-1.0.tar.gz"
            ]
        );
        let data = get("alpha-data-1.0.bin");
        assert_eq!(
            (data.size, data.uris.as_slice()),
            (
                Some(3000),
                ["https://a.example/get?id=7".to_owned()].as_slice()
            )
        );
        assert_eq!(
            data.digests.keys().collect::<Vec<_>>(),
            ["BLAKE2B", "SHA512"]
        );
        // RESTRICT=fetch: manual unless an EAPI 8 fetch+ URI lifts it.
        let beta = get("beta-2.0.zip");
        assert!(beta.restrict.fetch && beta.restrict.mirror && beta.uris.is_empty());
        let free = get("beta-free-2.0.tar.gz");
        assert!(!free.restrict.fetch && free.restrict.mirror);
        assert_eq!(free.uris, ["https://beta.example/beta-free-2.0.tar.gz"]);
        // primaryuri: upstream, thirdpartymirrors, then /etc/portage/mirrors.
        let gamma = get("gamma-1.0.tar.gz");
        assert!(gamma.restrict.primaryuri && gamma.restrict.mirror);
        assert_eq!(
            gamma.uris,
            [
                "https://g1.example/gamma-1.0.tar.gz",
                "https://ftp.example.org/gnu/gamma/gamma-1.0.tar.gz",
                "https://alt.example.net/gnu/gamma/gamma-1.0.tar.gz",
                "https://custom.example/gnu/gamma/gamma-1.0.tar.gz"
            ]
        );
        // Shared distfile: one entry, both owners, restrictions merged.
        let common = get("common-1.tar.gz");
        assert_eq!(
            common.owners,
            ["app-misc/gamma-1.0::test", "app-misc/alpha-1.0::test"]
        );
        assert!(common.restrict.mirror && common.restrict.primaryuri);
        assert_eq!(common.uris.len(), 2);
    }

    #[test]
    fn fetch_all_uri_ignores_use() {
        let Some(p) = prefix("fetchall", false) else {
            return;
        };
        let m = probe(&p, &["-1", "--fetch-all-uri", "app-misc/alpha"], &[]).unwrap();
        assert!(
            m.distfiles
                .iter()
                .any(|d| d.filename == "alpha-doc-1.0.tar.gz")
        );
    }

    #[test]
    fn hybrid_live_ebuild_keeps_static_src_uri() {
        let Some(p) = prefix("hybrid", false) else {
            return;
        };
        let m = probe(&p, &["-1", "app-misc/hybrid-live"], &[]).unwrap();
        assert_eq!(m.distfiles.len(), 1);
        assert_eq!(m.distfiles[0].filename, "hybrid-vendor-1.tar.gz");
        assert_eq!(m.distfiles[0].size, Some(9000));
        assert_eq!(
            m.distfiles[0].uris,
            ["https://h.example/hybrid-vendor-1.tar.gz"]
        );
    }

    #[test]
    fn binrepo_location_gets_absolute_cache_path() {
        let Some(p) = prefix("binrepo", true) else {
            return;
        };
        let m = probe(&p, &["-1", "-G", "dev-libs/delta"], &[]).unwrap();
        assert!(m.distfiles.is_empty());
        let b = &m.binpkgs[0];
        assert_eq!(
            (b.cpv.as_str(), b.build_id, b.binhost.as_str()),
            ("dev-libs/delta-1.0", Some(3), "testbin")
        );
        // binrepos.conf without PORTAGE_BINHOST: emerge caches in
        // ${EPREFIX}/var/cache/binhost/<name>/<PATH>, emitted as explicit
        // `base_dir` plus strictly relative `path` (S-01).
        assert_eq!(
            b.base_dir.as_deref(),
            Some(p.0.join("var/cache/binhost/testbin").as_path())
        );
        assert_eq!(b.path, Path::new("dev-libs/delta/delta-1.0-3.gpkg.tar"));
        assert_eq!((b.size, b.mtime), (Some(4096), Some(1_765_000_100)));
        // The global binrepos.conf defaults verify-signature = true.
        assert_eq!(b.signature, SignaturePolicy::Required);
        assert_eq!(b.digests.keys().collect::<Vec<_>>(), ["SHA1"]);
        assert_eq!(
            b.uris,
            [format!(
                "file://{}/binhost/dev-libs/delta/delta-1.0-3.gpkg.tar",
                p.0.display()
            )]
        );
    }

    #[test]
    fn portage_binhost_lands_in_pkgdir_multi_instance_path() {
        let Some(p) = prefix("binhost", false) else {
            return;
        };
        let uri = format!("file://{}/binhost", p.0.display());
        let m = probe(
            &p,
            &["-1", "-G", "dev-libs/delta"],
            &[("PORTAGE_BINHOST", uri)],
        )
        .unwrap();
        let b = &m.binpkgs[0];
        assert_eq!(b.base_dir, None);
        assert_eq!(b.path, Path::new("dev-libs/delta/delta-1.0-3.gpkg.tar"));
        assert_eq!(b.signature, SignaturePolicy::IfPresent);
    }

    #[test]
    fn binrepo_verify_signature_false_maps_to_ignore() {
        let Some(p) = prefix("nosig", true) else {
            return;
        };
        let conf = format!(
            "[testbin]\nsync-uri = file://{}/binhost\npriority = 5\nverify-signature = false\n",
            p.0.display()
        );
        fs::write(p.0.join("etc/portage/binrepos.conf"), conf).unwrap();
        let m = probe(&p, &["-1", "-G", "dev-libs/delta"], &[]).unwrap();
        assert_eq!(m.binpkgs[0].signature, SignaturePolicy::Ignore);
    }

    #[test]
    fn inject_registers_landed_pkgdir_binpkg_so_portage_reuses_it() {
        let Some(p) = prefix("inject", false) else {
            return;
        };
        // Build a minimal valid unsigned gpkg-1 archive and matching Packages index.
        let make_gpkg = r#"
import hashlib, io, os, sys, tarfile
root = sys.argv[1]
meta_buf, img_buf = io.BytesIO(), io.BytesIO()
with tarfile.open(fileobj=meta_buf, mode="w:gz") as mt:
    for k, v in {
        "BUILD_ID": "3", "BUILD_TIME": "1765000000", "CATEGORY": "dev-libs",
        "CHOST": "x86_64-pc-linux-gnu", "DEFINED_PHASES": "-", "EAPI": "8",
        "KEYWORDS": "amd64", "PF": "delta-1.0", "SLOT": "0", "USE": "amd64",
        "repository": "test",
    }.items():
        b = (v + "\n").encode()
        ti = tarfile.TarInfo(f"metadata/{k}"); ti.size = len(b)
        mt.addfile(ti, io.BytesIO(b))
with tarfile.open(fileobj=img_buf, mode="w:gz") as it:
    ti = tarfile.TarInfo("image/"); ti.type = tarfile.DIRTYPE; it.addfile(ti)
meta, img = meta_buf.getvalue(), img_buf.getvalue()
h = lambda d: f"BLAKE2B {hashlib.blake2b(d).hexdigest()} SHA512 {hashlib.sha512(d).hexdigest()}"
manifest = (f"DATA gpkg-1 0 {h(b'')}\nDATA metadata.tar.gz {len(meta)} {h(meta)}\n"
            f"DATA image.tar.gz {len(img)} {h(img)}\n").encode()
gpkg = os.path.join(root, "binhost/dev-libs/delta/delta-1.0-3.gpkg.tar")
os.makedirs(os.path.dirname(gpkg), exist_ok=True)
with tarfile.open(gpkg, "w") as gt:
    for n, d in [("gpkg-1", b""), ("metadata.tar.gz", meta), ("image.tar.gz", img), ("Manifest", manifest)]:
        ti = tarfile.TarInfo(f"delta-1.0-3/{n}"); ti.size = len(d)
        gt.addfile(ti, io.BytesIO(d))
raw = open(gpkg, "rb").read()
with open(os.path.join(root, "binhost/Packages"), "w") as f:
    f.write(
        "ARCH: amd64\nPACKAGES: 1\nTIMESTAMP: 1766000000\nVERSION: 0\n\n"
        f"BUILD_ID: 3\nBUILD_TIME: 1765000000\nCHOST: x86_64-pc-linux-gnu\n"
        f"CPV: dev-libs/delta-1.0\nDEFINED_PHASES: -\nEAPI: 8\nKEYWORDS: amd64\n"
        f"MD5: {hashlib.md5(raw).hexdigest()}\nMTIME: 1765000100\n"
        f"PATH: dev-libs/delta/delta-1.0-3.gpkg.tar\nREPO: test\n"
        f"SHA1: {hashlib.sha1(raw).hexdigest()}\nSIZE: {len(raw)}\nSLOT: 0\nUSE: amd64\n\n"
    )
"#;
        let st = Command::new("python3")
            .args(["-c", make_gpkg])
            .arg(&p.0)
            .status()
            .unwrap();
        assert!(st.success());
        // Build an alternate PORTAGE_CONFIGROOT with its own PKGDIR so forwarding
        // `--config-root` from emerge args into `inject` is directly exercised.
        let alt_cr = p.0.join("alt-cr");
        let alt_pkgdir = p.0.join("alt-pkgdir");
        copy_tree(&p.0.join("etc/portage"), &alt_cr.join("etc/portage"));
        fs::write(
            alt_cr.join("etc/portage/make.conf"),
            format!(
                "DISTDIR=\"{}/var/cache/distfiles\"\nPKGDIR=\"{}\"\n\
                 FEATURES=\"-news -sandbox -usersandbox -userpriv -userfetch binpkg-multi-instance pkgdir-index-trusted\"\n",
                p.0.display(),
                alt_pkgdir.display()
            ),
        )
        .unwrap();
        let alt_cr_str = alt_cr.to_str().unwrap();

        let uri = format!("file://{}/binhost", p.0.display());
        let before = probe(
            &p,
            &["-1", "-G", "--config-root", alt_cr_str, "dev-libs/delta"],
            &[("PORTAGE_BINHOST", uri.clone())],
        )
        .unwrap();
        assert_eq!(before.settings.pkgdir, alt_pkgdir);
        assert_eq!(before.binpkgs.len(), 1);
        let b = &before.binpkgs[0];
        let dest = before.settings.pkgdir.join(&b.path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(
            p.0.join("binhost/dev-libs/delta/delta-1.0-3.gpkg.tar"),
            &dest,
        )
        .unwrap();
        // Set mtime to match remote _mtime_, as mortis-fetch does on land.
        let touch = "import os,sys; t=int(sys.argv[2]); os.utime(sys.argv[1], (t, t))";
        assert!(
            Command::new("python3")
                .args(["-c", touch])
                .arg(&dest)
                .arg(b.mtime.unwrap().to_string())
                .status()
                .unwrap()
                .success()
        );

        // Under FEATURES=pkgdir-index-trusted, an unindexed file is still remote.
        let unindexed = probe(
            &p,
            &["-1", "-G", "--config-root", alt_cr_str, "dev-libs/delta"],
            &[("PORTAGE_BINHOST", uri.clone())],
        )
        .unwrap();
        assert_eq!(unindexed.binpkgs.len(), 1);

        let mut env = PortageEnv::default();
        env.extra
            .push(("PORTAGE_OVERRIDE_EPREFIX".into(), p.0.clone().into()));
        let entries = vec![(b.cpv.clone(), dest.clone())];
        // Forward `--config-root` from emerge args (without setting env.config_root/pkgdir).
        let emerge_args = vec![
            OsString::from("--config-root"),
            OsString::from(alt_cr_str),
            OsString::from("-G"),
            OsString::from("dev-libs/delta"),
        ];
        assert!(env.inject(&emerge_args, &entries).unwrap().is_empty());
        // Second call hits the already-indexed fast path.
        assert!(env.inject(&emerge_args, &entries).unwrap().is_empty());

        // Portage now resolves the local PKGDIR instance; no remote download needed.
        let after = probe(
            &p,
            &["-1", "-G", "--config-root", alt_cr_str, "dev-libs/delta"],
            &[("PORTAGE_BINHOST", uri)],
        )
        .unwrap();
        assert!(
            after.binpkgs.is_empty(),
            "expected local reuse, got {after:?}"
        );
        assert!(alt_pkgdir.join("Packages").is_file());
        assert!(!p.0.join("var/cache/binpkgs/Packages").exists());
    }

    fn assert_unresolved_nope(err: &str) {
        assert!(!err.contains('\x1b'), "unexpected ANSI escape in {err:?}");
        assert!(
            err.contains("portage resolve: dependency resolution failed"),
            "{err}"
        );
        assert!(
            err.contains("there are no ebuilds to satisfy \"app-misc/nope\""),
            "{err}"
        );
    }

    #[test]
    fn resolution_failure_is_a_structured_error() {
        let Some(p) = prefix("error", false) else {
            return;
        };
        let err = probe(&p, &["-1", "app-misc/nope"], &[])
            .unwrap_err()
            .to_string();
        assert_unresolved_nope(&err);
        let color_env = [
            ("NOCOLOR", "false".to_owned()),
            ("NO_COLOR", String::new()),
            ("FORCE_COLOR", "1".to_owned()),
            ("PYTHON_COLORS", "1".to_owned()),
            ("TERM", "xterm-256color".to_owned()),
            ("EMERGE_DEFAULT_OPTS", "--color=y".to_owned()),
        ];
        let err = probe(&p, &["-1", "--color=y", "app-misc/nope"], &color_env)
            .unwrap_err()
            .to_string();
        assert_unresolved_nope(&err);
        let err = probe(&p, &["--bogus-option"], &color_env)
            .unwrap_err()
            .to_string();
        assert!(!err.contains('\x1b'), "unexpected ANSI escape in {err:?}");
        assert!(
            err.contains("portage usage: invalid emerge arguments"),
            "{err}"
        );
    }

    #[test]
    fn resolution_failure_strips_ansi_on_pty() {
        let Some(p) = prefix("error-pty", false) else {
            return;
        };
        let pty_harness = r#"
import os, pty, select, subprocess, sys
script = sys.stdin.read()
master, slave = pty.openpty()
proc = subprocess.Popen(
    [sys.executable, "-c", script, "plan", *sys.argv[1:]],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=slave,
    close_fds=True,
)
os.close(slave)
out_fd = proc.stdout.fileno()
fds, chunks = [out_fd, master], []
while fds:
    ready, _, _ = select.select(fds, [], [], 1.0)
    for fd in ready:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            fds.remove(fd)
        elif fd == out_fd:
            chunks.append(data)
    if out_fd not in fds and proc.poll() is not None:
        break
rc = proc.wait()
os.close(master)
proc.stdout.close()
sys.stdout.buffer.write(b"".join(chunks))
sys.exit(rc)
"#;
        let run_pty = |args: &[&str], default_opts: &str| -> String {
            let mut cmd = Command::new("python3");
            cmd.args(["-c", pty_harness])
                .args(args)
                .env("PORTAGE_OVERRIDE_EPREFIX", &p.0)
                .env("TERM", "xterm-256color")
                .env("NOCOLOR", "false")
                .env("NO_COLOR", "")
                .env("FORCE_COLOR", "1")
                .env("PYTHON_COLORS", "1")
                .env("EMERGE_DEFAULT_OPTS", default_opts)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            let mut child = cmd.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(SCRIPT.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let json: Value = serde_json::from_slice(&out.stdout).unwrap();
            describe(&json["error"])
        };
        assert_unresolved_nope(&run_pty(&["-1", "app-misc/nope"], ""));
        assert_unresolved_nope(&run_pty(&["-1", "--color=y", "app-misc/nope"], "--color=y"));
        let usage_err = run_pty(&["--bogus-option"], "");
        assert!(
            !usage_err.contains('\x1b'),
            "unexpected ANSI escape in {usage_err:?}"
        );
        assert!(
            usage_err.contains("portage usage: invalid emerge arguments"),
            "{usage_err}"
        );
    }
}
