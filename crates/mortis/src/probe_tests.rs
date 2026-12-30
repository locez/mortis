//! Runs the real probe against a self-contained Portage fixture
//! (`tests/fixtures/portage`, EPREFIX-relocated); skipped when the
//! host has no Portage Python API.
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use mortis_plan::SignaturePolicy;

use super::*;

/// Outer Portage ebuild environment variables scrubbed in isolated unit
/// tests so `cargo test -p mortis` runs hermetically inside `ebuild src_test`
/// on any architecture without `export -n` workarounds.
const OUTER_PORTAGE_VARS: &[&str] = &[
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

pub(super) fn scrub_outer_portage_env(cmd: &mut Command) {
    for var in OUTER_PORTAGE_VARS {
        cmd.env_remove(var);
    }
    for (k, _) in std::env::vars_os() {
        let bytes = k.as_bytes();
        if bytes.starts_with(b"PORTAGE_") || bytes.starts_with(b"SANDBOX_") {
            cmd.env_remove(&k);
        }
    }
}

fn system_python() -> PathBuf {
    resolve_system_python("")
}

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
    let has_portage = Command::new(system_python())
        .args(["-I", "-X", "utf8", "-c", "import portage"])
        .current_dir("/")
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
    let mut env = PortageEnv {
        scrub_outer_portage_env: true,
        ..PortageEnv::default()
    };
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

    let mut env = PortageEnv {
        scrub_outer_portage_env: true,
        ..PortageEnv::default()
    };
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
    [sys.executable, "-I", "-X", "utf8", "-c", script, "plan", *sys.argv[1:]],
    cwd="/",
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
        let mut cmd = Command::new(system_python());
        scrub_outer_portage_env(&mut cmd);
        cmd.args(["-I", "-X", "utf8", "-c", pty_harness])
            .args(args)
            .current_dir("/")
            .env("PORTAGE_OVERRIDE_EPREFIX", &p.0)
            .env("PORTAGE_CONFIGROOT", &p.0)
            .env("ROOT", "/")
            .env("SYSROOT", "/")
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

#[test]
fn resolve_system_python_prefers_eprefix_then_usr_bin_and_skips_venv() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = std::env::temp_dir().join(format!("mortis-probe-syspy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let epfx = tmp.join("opt/gentoo");
    let epfx_py = epfx.join("usr/bin/python3");
    let sys_py = tmp.join("usr/bin/python3");
    let missing_sys_py = tmp.join("missing/usr/bin/python3");
    let venv = tmp.join("venv");
    let venv_py = venv.join("bin/python3");
    let venv_alias = tmp.join("venv-bin-link");
    let alt_dir = tmp.join("opt/sys/bin");
    let alt_py = alt_dir.join("python3");
    for p in [&epfx_py, &sys_py, &venv_py, &alt_py] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    symlink(venv.join("bin"), &venv_alias).unwrap();

    let path_env = format!(
        ":relative/bin:{}:{}:{}",
        venv.join("bin").display(),
        venv_alias.display(),
        alt_dir.display()
    );

    // 1. EPREFIX/usr/bin/python3 wins over default /usr/bin/python3 when executable.
    assert_eq!(
        mortis_store::config::resolve_system_python_with(
            &epfx.to_string_lossy(),
            Some(OsStr::new(&path_env)),
            Some(venv.as_os_str()),
            &sys_py,
        ),
        epfx_py
    );
    // 2. Default /usr/bin/python3 wins over active VIRTUAL_ENV in PATH.
    assert_eq!(
        mortis_store::config::resolve_system_python_with(
            "",
            Some(OsStr::new(&path_env)),
            Some(venv.as_os_str()),
            &sys_py,
        ),
        sys_py
    );
    // 3. Without default /usr/bin/python3, skips empty/relative PATH, VIRTUAL_ENV/bin,
    //    and symlinked VIRTUAL_ENV/bin aliases.
    assert_eq!(
        mortis_store::config::resolve_system_python_with(
            "",
            Some(OsStr::new(&path_env)),
            Some(venv.as_os_str()),
            &missing_sys_py,
        ),
        alt_py
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn probe_isolates_python_env_sysroot_and_redirects_os_fd1() {
    let Some(p) = prefix("env-hardening", false) else {
        return;
    };
    // Poison PYTHONPATH with a malicious `portage.py` that prints to stdout and exits 42,
    // plus PYTHONWARNINGS=error, PYTHONIOENCODING=ascii, PYTHONVERBOSE=1, LC_ALL=C,
    // and cross-compile SYSROOT=/mnt/cross (E1-02 / E3-02 / E3-08).
    let poison_dir = p.0.join("poison-py");
    fs::create_dir_all(&poison_dir).unwrap();
    fs::write(
        poison_dir.join("portage.py"),
        "print('HIJACKED_STDOUT'); raise SystemExit(42)\n",
    )
    .unwrap();
    let m = probe(
        &p,
        &["-1", "app-misc/alpha"],
        &[
            ("PYTHONPATH", poison_dir.display().to_string()),
            ("PYTHONUSERBASE", poison_dir.display().to_string()),
            ("PYTHONWARNINGS", "error".to_owned()),
            ("PYTHONIOENCODING", "ascii".to_owned()),
            ("PYTHONVERBOSE", "1".to_owned()),
            ("LC_ALL", "C".to_owned()),
            ("SYSROOT", "/mnt/cross-invalid".to_owned()),
        ],
    )
    .expect("probe must ignore poisoned PYTHON* env and pin SYSROOT=/ when ROOT=/");
    assert!(
        m.distfiles.iter().any(|d| d.filename == "alpha-1.0.tar.gz"),
        "{:?}",
        m.distfiles
    );

    // E3-11: verify probe.py's `_setup_io()` redirects OS fd 1 -> fd 2 so child
    // subprocesses writing directly to OS fd 1 cannot corrupt JSON stdout.
    let lib = SCRIPT.split("if __name__ ==").next().unwrap();
    let fd_test = format!(
        "{lib}\n\
         import subprocess\n\
         out = _setup_io()\n\
         subprocess.run(['/bin/sh', '-c', 'printf SUBPROC_FD1_NOISE'], check=True)\n\
         json.dump({{'ok': True}}, out)\n\
         out.write('\\n'); out.flush(); out.close()\n"
    );
    let res = Command::new(system_python())
        .args(["-I", "-X", "utf8", "-c", &fd_test])
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(res.status.success(), "{:?}", res.status);
    let parsed: Value = serde_json::from_slice(&res.stdout)
        .expect("stdout must contain pure JSON with zero subprocess fd-1 leakage");
    assert_eq!(parsed["ok"], true);
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("SUBPROC_FD1_NOISE"),
        "subprocess fd-1 output should land on stderr"
    );
}

#[test]
fn sec6_probe_scrubs_root_linker_shell_and_python_hijack_env() {
    let mut env = PortageEnv {
        scrub_outer_portage_env: true,
        ..PortageEnv::default()
    };
    let poisoned = [
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("LD_AUDIT", "/tmp/audit.so"),
        ("LD_LIBRARY_PATH", "/tmp/libs"),
        ("LD_ORIGIN_PATH", "/tmp/origin"),
        ("BASH_FUNC_evil%%", "() { echo pwn; }"),
        ("BASH_ENV", "/tmp/evil.sh"),
        ("ENV", "/tmp/evil-sh"),
        ("IFS", ":"),
        ("CDPATH", "/tmp"),
        ("SHELLOPTS", "xtrace"),
        ("BASHOPTS", "extdebug"),
        ("PYTHONPATH", "/tmp/py"),
        ("PYTHONSTARTUP", "/tmp/startup.py"),
        ("PYTHONSAFEPATH", "1"),
        ("EPYTHON", "python3.99"),
        ("PERL5OPT", "-Mevil"),
        ("NODE_OPTIONS", "--require=/tmp/evil.js"),
        ("GCONV_PATH", "/tmp/gconv"),
    ];
    for &(k, v) in &poisoned {
        env.extra.push((k.to_owned(), OsString::from(v)));
    }
    env.extra
        .push(("MORTIS_KEEP_PROBE".to_owned(), OsString::from("kept")));

    let root_cmd = env.build_command("plan", &[], true);
    let args: Vec<&OsStr> = root_cmd.get_args().collect();
    assert_eq!(
        &args[..5],
        &[
            OsStr::new("-I"),
            OsStr::new("-B"),
            OsStr::new("-X"),
            OsStr::new("utf8"),
            OsStr::new("-c"),
        ],
        "probe must isolate python3 via -I -B -X utf8 instead of exporting PYTHONSAFEPATH=1"
    );
    assert_eq!(root_cmd.get_current_dir(), Some(Path::new("/")));
    let env_map: std::collections::HashMap<&OsStr, Option<&OsStr>> = root_cmd.get_envs().collect();
    for &(k, _) in &poisoned {
        assert_eq!(
            env_map.get(OsStr::new(k)).copied().flatten(),
            None,
            "PortageEnv::build_command(root=true) failed to scrub {k}"
        );
    }
    assert_eq!(
        env_map
            .get(OsStr::new("PYTHONNOUSERSITE"))
            .copied()
            .flatten(),
        Some(OsStr::new("1"))
    );
    assert_ne!(
        env_map
            .get(OsStr::new("PYTHONDONTWRITEBYTECODE"))
            .copied()
            .flatten(),
        Some(OsStr::new("1"))
    );
    assert_eq!(
        env_map.get(OsStr::new("PYTHONSAFEPATH")).copied().flatten(),
        None
    );
    assert_eq!(
        env_map
            .get(OsStr::new("MORTIS_KEEP_PROBE"))
            .copied()
            .flatten(),
        Some(OsStr::new("kept"))
    );

    // Empirically confirm via spawned /bin/bash that scrubbed env vars are absent
    // and BASH_ENV / BASH_FUNC_* cannot execute when `scrub_command_env_with_root` runs.
    let tmp = std::env::temp_dir().join(format!("mortis-probe-sec6-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let pwn = tmp.join("pwned");
    let evil = tmp.join("evil.sh");
    fs::write(&evil, format!("touch '{}'\n", pwn.display())).unwrap();

    let mut sh = Command::new("/bin/bash");
    sh.args([
        "-c",
        "printf '%s|%s|%s|%s|%s|%s|%s|' \
         \"${LD_PRELOAD:-<unset>}\" \"${LD_ORIGIN_PATH:-<unset>}\" \
         \"${BASH_ENV:-<unset>}\" \"${PYTHONPATH:-<unset>}\" \
         \"${EPYTHON:-<unset>}\" \"${PYTHONSAFEPATH:-<unset>}\" \
         \"${PYTHONNOUSERSITE:-<unset>}\"; \
         env | grep -c '^BASH_FUNC_' || true",
    ])
    .env("LD_PRELOAD", "/tmp/evil.so")
    .env("LD_ORIGIN_PATH", "/tmp/origin")
    .env("BASH_ENV", &evil)
    .env("BASH_FUNC_evil%%", "() { touch /tmp/bad; }")
    .env("PYTHONPATH", "/tmp/py")
    .env("PYTHONSAFEPATH", "1")
    .env("EPYTHON", "python3.99");
    scrub_command_env_with_root(&mut sh, ScrubProfile::PortageSubprocess, true);
    let out = sh.output().unwrap();
    assert!(out.status.success());
    assert!(!pwn.exists(), "BASH_ENV executed despite probe env scrub");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "<unset>|<unset>|<unset>|<unset>|<unset>|<unset>|1|0"
    );
    let _ = fs::remove_dir_all(&tmp);
}
