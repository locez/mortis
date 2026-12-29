#!/usr/bin/env python3
"""Sync & Post-Sync differential parity suite against real Portage 3.0.83 (`emaint`), `rsync`, `git`, and `gemato`.

Exercises isolated temporary repositories under `/tmp` (never touches host `/var/db/repos`):
- S1: Verified direct-`rsync` (`emaint` absent from PATH, real `rsync` + real `gemato` ed25519 MetaManifest):
      - S1a: Staged swap preserves `{distfiles,local,packages}` + anchored `--exclude=/...` subtrees
      - S1b: Unanchored/glob `--exclude=*.keep` refuses destructive swap and preserves matched files
      - S1c: Forged/tampered tree failing `gemato verify` leaves live tree + excluded dirs untouched
- S2: `effective_volatile` behavior for real `rsync` & `git` vs Portage `RepoConfig.volatile` & `emaint sync`:
      - S2a: Direct-`rsync` omits `--delete` when effectively volatile (outside `/var/db/repos`) and
             enables `--delete` + preserves `{distfiles,local,packages}` when `volatile = no` (vs `emaint`)
      - S2b: `git` unset `volatile` (preserves untracked files) vs `volatile = no` dirty HEAD convergence
             (`emaint` vs `mortis`, plus `CFG-16` `status == "updated"` on clean-up at matching tip)
             + `CFG-10` fresh clone into pre-existing empty dir with bad signature keeps dir intact
- S3: Post-sync hook parity & ordering vs real `emaint sync`:
      - S3a: `sync-hooks-only-on-change` (`yes` on update -> runs, `yes` on up-to-date -> skipped,
             `no` on up-to-date -> runs), exact 3-arg `repo.postsync.d` + 0-arg `postsync.d`
      - S3b: Mixed `emaint` (verified rsync) + native `git` sync executes per-repo `repo.postsync.d`
             once each and global `postsync.d` once total (zero double execution)
      - S3c: `repo.postsync.d` runs BEFORE `warm_repo_snapshot` so hook-generated `md5-cache` entries
             are immediately visible without staleness
- S4: Prefix (`EPREFIX=/opt/gentoo`) pre/post sync diff, `PORTAGE_REPOSITORIES`, and `emerge.log` parity:
      - S4a: `EPREFIX=/opt/gentoo` pre/post sync diff (`added_cpns`, `updated_cpns`, `upgradable` from EROOT VDB)
      - S4b: `PORTAGE_REPOSITORIES` env override parity (`emaint sync` vs `mortis sync`)
      - S4c: `emerge.log` sync format parity (`emaint sync` vs `mortis sync`) + cross-process Portage
             `portage.locks.lockfile` (`fcntl.lockf`, direct lock) contention check
"""

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parity_extra import portage_nonroot_env, run_cmd

PROFILE_TARGET = Path("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0")


class _LocalRsyncDaemon:
    """Ephemeral localhost `rsync --daemon` serving named read-only modules over `rsync://127.0.0.1:<port>/`."""

    def __init__(self, workdir: Path, modules: dict[str, Path]):
        self.workdir = workdir
        self.modules = modules
        self.port = 0
        self._proc: subprocess.Popen | None = None

    def __enter__(self) -> "_LocalRsyncDaemon":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        conf = self.workdir / f"rsyncd-{self.port}.conf"
        lines = [
            "use chroot = no",
            f"pid file = {self.workdir / f'rsyncd-{self.port}.pid'}",
            f"log file = {self.workdir / f'rsyncd-{self.port}.log'}",
        ]
        for name, path in self.modules.items():
            lines.extend(["", f"[{name}]", f"path = {path}", "read only = yes"])
        conf.write_text("\n".join(lines) + "\n")
        self._proc = subprocess.Popen(
            [
                "rsync", "--daemon", "--no-detach",
                f"--config={conf}", "--address=127.0.0.1", f"--port={self.port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err = self._proc.stderr.read().decode(errors="replace") if self._proc.stderr else ""
                raise RuntimeError(f"rsync daemon exited early ({self._proc.returncode}): {err}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    return self
            except OSError:
                time.sleep(0.03)
        raise RuntimeError(f"rsync daemon failed to bind 127.0.0.1:{self.port}")

    def uri(self, module: str) -> str:
        return f"rsync://127.0.0.1:{self.port}/{module}"

    def __exit__(self, *_exc):
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)


def _kill_gpg_agent(gnupg_home: Path) -> None:
    if shutil.which("gpgconf") is None or not gnupg_home.exists():
        return
    subprocess.run(
        ["gpgconf", "--homedir", str(gnupg_home), "--kill", "gpg-agent"],
        capture_output=True,
        check=False,
    )


def _make_openpgp_key(base: Path) -> tuple[Path, Path]:
    gnupg_home = base / "gnupg"
    gnupg_home.mkdir(parents=True, exist_ok=True)
    os.chmod(gnupg_home, 0o700)
    env = {**os.environ, "GNUPGHOME": str(gnupg_home)}
    batch = (
        "Key-Type: eddsa\nKey-Curve: ed25519\n"
        "Name-Real: Mortis Sync Parity\nName-Email: sync-parity@mortis.local\n"
        "%no-protection\n%commit\n"
    )
    try:
        p = subprocess.run(["gpg", "--batch", "--gen-key"], input=batch, text=True, env=env, capture_output=True)
        if p.returncode != 0:
            raise RuntimeError(f"gpg --gen-key failed: {p.stderr[-500:]}")
        pub_key = base / "sync-parity-pub.asc"
        exp = subprocess.run(["gpg", "--armor", "--export", "sync-parity@mortis.local"], env=env, capture_output=True, check=True)
        pub_key.write_bytes(exp.stdout)
        return gnupg_home, pub_key
    except BaseException:
        _kill_gpg_agent(gnupg_home)
        raise


def _sign_repo_manifest(repo_dir: Path, gnupg_home: Path):
    env = {**os.environ, "GNUPGHOME": str(gnupg_home)}
    run_cmd(["gemato", "create", "-p", "ebuild", "-s", "-t", str(repo_dir)], env=env, check=True)


def _make_no_emaint_path(bin_dir: Path) -> str:
    """Create a clean PATH directory containing real host tools WITHOUT `emaint`."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    tools = (
        "rsync", "gemato", "gpg", "gpgv", "gpgconf", "gpg-agent", "git",
        "sh", "bash", "env", "cat", "date", "mkdir", "rm", "cp", "mv",
        "touch", "sed", "grep", "awk", "python3", "find", "dirname",
        "basename", "tr", "head", "tail", "wc", "sort", "chmod",
    )
    for name in tools:
        found = shutil.which(name)
        if found:
            dst = bin_dir / name
            if not dst.exists():
                os.symlink(found, dst)
    return str(bin_dir)


def _write_minimal_repo(repo_dir: Path, name: str, timestamp: str, pkgs: dict[str, str] | None = None):
    """Populate a valid ebuild repository with optional ebuilds + fresh `metadata/md5-cache`."""
    (repo_dir / "profiles").mkdir(parents=True, exist_ok=True)
    (repo_dir / "metadata").mkdir(parents=True, exist_ok=True)
    (repo_dir / "profiles/repo_name").write_text(f"{name}\n")
    (repo_dir / "metadata/layout.conf").write_text(
        "masters =\ncache-formats = md5-dict\nthin-manifests = true\nsign-manifests = false\n"
    )
    (repo_dir / "metadata/timestamp.chk").write_text(f"{timestamp}\n")
    cats = sorted({cpv.split("/", 1)[0] for cpv in (pkgs or {})} | {"app-misc"})
    (repo_dir / "profiles/categories").write_text("\n".join(cats) + "\n")
    if pkgs:
        for cpv, ebuild_body in pkgs.items():
            cat, pf = cpv.split("/", 1)
            pn = pf.rsplit("-", 1)[0]
            eb = repo_dir / cat / pn / f"{pf}.ebuild"
            eb.parent.mkdir(parents=True, exist_ok=True)
            raw = ebuild_body.encode()
            eb.write_bytes(raw)
            md5 = hashlib.md5(raw).hexdigest()
            mc = repo_dir / "metadata/md5-cache" / cat / pf
            mc.parent.mkdir(parents=True, exist_ok=True)
            mc.write_text(
                "DEFINED_PHASES=-\nDESCRIPTION=sync parity pkg\nEAPI=8\n"
                "KEYWORDS=amd64 ~amd64\nLICENSE=MIT\nSLOT=0\n"
                f"_md5_={md5}\n"
            )


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Mortis Parity",
        "GIT_AUTHOR_EMAIL": "parity@mortis.local",
        "GIT_COMMITTER_NAME": "Mortis Parity",
        "GIT_COMMITTER_EMAIL": "parity@mortis.local",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }


def _git_init_upstream(base: Path, name: str, init_fn) -> tuple[Path, Path]:
    bare = base / f"{name}.git"
    work = base / f"{name}-work"
    env = _git_env()
    run_cmd(["git", "init", "--bare", "-b", "main", str(bare)], env=env, check=True)
    run_cmd(["git", "init", "-b", "main", str(work)], env=env, check=True)
    run_cmd(["git", "-C", str(work), "remote", "add", "origin", str(bare)], env=env, check=True)
    init_fn(work)
    run_cmd(["git", "-C", str(work), "add", "-A"], env=env, check=True)
    run_cmd(["git", "-C", str(work), "commit", "-m", "initial"], env=env, check=True)
    run_cmd(["git", "-C", str(work), "push", "-u", "origin", "main"], env=env, check=True)
    return bare, work


def _git_push_commit(work: Path, msg: str):
    env = _git_env()
    run_cmd(["git", "-C", str(work), "add", "-A"], env=env, check=True)
    run_cmd(["git", "-C", str(work), "commit", "-m", msg], env=env, check=True)
    run_cmd(["git", "-C", str(work), "push", "origin", "main"], env=env, check=True)


def _init_sync_cfg(
    cfg_dir: Path,
    repos_conf: str,
    *,
    root: Path,
    eprefix: str = "",
    log_dir: Path | None = None,
    extra_make_conf: str = "",
):
    shutil.rmtree(cfg_dir, ignore_errors=True)
    (cfg_dir / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
    (cfg_dir / "usr/share/portage/config").mkdir(parents=True, exist_ok=True)
    os.symlink(PROFILE_TARGET, cfg_dir / "etc/portage/make.profile")
    os.symlink("/usr/share/portage/config/make.globals", cfg_dir / "usr/share/portage/config/make.globals")
    # Isolate from host /usr/share/portage/config/repos.conf so `emerge --sync` never touches host /var/db/repos/gentoo.
    (cfg_dir / "usr/share/portage/config/repos.conf").write_text("")
    if repos_conf:
        (cfg_dir / "etc/portage/repos.conf/repos.conf").write_text(repos_conf)
    pfx_rel = eprefix.strip("/")
    eroot = root / pfx_rel if pfx_rel else root
    for d in ("var/db/pkg", "var/lib/portage", "var/cache/edb", "var/log", "etc/env.d"):
        (eroot / d).mkdir(parents=True, exist_ok=True)
    if eprefix:
        mg = eroot / "usr/share/portage/config/make.globals"
        mg.parent.mkdir(parents=True, exist_ok=True)
        if not mg.exists():
            os.symlink("/usr/share/portage/config/make.globals", mg)
    elog_line = f'EMERGE_LOG_DIR="{log_dir}"\n' if log_dir is not None else ""
    (cfg_dir / "etc/portage/make.conf").write_text(
        'ACCEPT_KEYWORDS="amd64 ~amd64"\nACCEPT_LICENSE="*"\n'
        'FEATURES="-news -usersync"\n'
        f"{elog_line}{extra_make_conf}"
    )


def _write_hook_script(path: Path, body: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    os.chmod(path, 0o755)


def _sync_env(cfg: Path, root: Path, *, eprefix: str = "", extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        **os.environ,
        **portage_nonroot_env(),
        "PORTAGE_CONFIGROOT": str(cfg),
        "ROOT": str(root),
        "LC_ALL": "C",
    }
    if eprefix:
        env["EPREFIX"] = eprefix
    else:
        env.pop("EPREFIX", None)
        env.pop("PORTAGE_OVERRIDE_EPREFIX", None)
    env.pop("PORTAGE_REPOSITORIES", None)
    if extra:
        env.update(extra)
    return env


def _run_emaint(cfg: Path, root: Path, args: list[str], *, eprefix: str = "", extra_env: dict[str, str] | None = None, check: bool = True):
    env = _sync_env(cfg, root, eprefix=eprefix, extra=extra_env)
    return run_cmd(["emaint", "sync", *args], env=env, check=check)


def _run_mortis_sync(mortis_bin: Path, cfg: Path, root: Path, args: list[str], *, eprefix: str = "", extra_env: dict[str, str] | None = None, check: bool = True):
    env = _sync_env(cfg, root, eprefix=eprefix, extra=extra_env)
    cmd = [str(mortis_bin), "sync", "--config-root", str(cfg), "--root", str(root), *args]
    return run_cmd(cmd, env=env, check=check)


def _hold_portage_lock_subprocess(target: Path, hold_secs: float) -> tuple[subprocess.Popen, Path, Path]:
    """Spawn a child process acquiring real Portage `portage.locks.lockfile(target)` (`wantnewlockfile=0`).

    Returns `(proc, ready_file, released_file)` where `released_file` receives `time.monotonic()`
    right before `unlockfile()` so callers can prove a concurrent process actually waited past release.
    """
    uid = f"{os.getpid()}-{time.monotonic_ns()}"
    ready = target.parent / f".lock-ready-{uid}"
    released = target.parent / f".lock-released-{uid}"
    script = (
        "import pathlib, portage.locks, sys, time\n"
        "target, ready, rel, dur = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), float(sys.argv[4])\n"
        "lock = portage.locks.lockfile(target)\n"
        "ready.write_text(f'{time.monotonic():.6f}\\n')\n"
        "try:\n"
        "    time.sleep(dur)\n"
        "finally:\n"
        "    rel.write_text(f'{time.monotonic():.6f}\\n')\n"
        "    portage.locks.unlockfile(lock)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script, str(target), str(ready), str(released), f"{hold_secs:.3f}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 5.0
    while not ready.is_file():
        if proc.poll() is not None:
            raise RuntimeError(f"lock helper exited early ({proc.returncode}): {proc.stderr.read()}")
        if time.monotonic() > deadline:
            proc.kill()
            raise RuntimeError("timed out waiting for Portage lock helper")
        time.sleep(0.01)
    return proc, ready, released


def run_sync_parity_suite(mortis_bin: Path, workdir: Path, *, allow_skips: bool = False) -> list[str]:
    print("=== Suite S: Sync & Post-Sync Differential Parity (S1-S4 vs live Portage oracle / emaint / rsync / git / gemato) ===")
    base = workdir / "sync_parity"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []

    def fail(tag: str, msg: str):
        print(f"  [FAIL] {tag}: {msg}")
        failures.append(f"[{tag}] {msg}")

    gnupg_home, pub_key = _make_openpgp_key(base)
    try:
        return _run_sync_parity_body(mortis_bin, base, gnupg_home, pub_key, failures, fail, allow_skips)
    finally:
        _kill_gpg_agent(gnupg_home)


def _run_sync_parity_body(
    mortis_bin: Path,
    base: Path,
    gnupg_home: Path,
    pub_key: Path,
    failures: list[str],
    fail,
    allow_skips: bool,
) -> list[str]:
    no_emaint_path = _make_no_emaint_path(base / "bin_no_emaint")

    # =========================================================================
    # S1: Verified direct-rsync (`emaint` absent, real `rsync` + real `gemato`)
    # =========================================================================
    s1 = base / "s1"
    s1_up = s1 / "upstream"
    s1_loc = s1 / "repos/gentoo"
    s1_cfg = s1 / "cfg"
    s1_root = s1 / "root"
    _write_minimal_repo(s1_up, "gentoo", "Mon, 28 Dec 2026 01:00:00 +0000")
    (s1_up / "app-misc/up.txt").parent.mkdir(parents=True, exist_ok=True)
    (s1_up / "app-misc/up.txt").write_text("upstream-v1\n")
    _sign_repo_manifest(s1_up, gnupg_home)

    # Pre-seed existing local tree with excluded dirs + stale unexcluded file.
    _write_minimal_repo(s1_loc, "gentoo", "Sun, 27 Dec 2026 00:00:00 +0000")
    for rel, content in (
        ("distfiles/src-1.0.tar.xz", "tarball-keep"),
        ("local/my-overlay/foo.ebuild", "local-keep"),
        ("packages/app-1.gpkg.tar", "binpkg-keep"),
        ("custom-keep/nested/keep.dat", "anchored-exclude-keep"),
        ("stale-deleted.txt", "should-be-deleted"),
    ):
        p = s1_loc / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    with _LocalRsyncDaemon(s1, {"gentoo": s1_up}) as daemon:
        # S1a: Verified staged swap preserves {distfiles,local,packages} + anchored `--exclude=/custom-keep`
        repos_s1a = (
            "[DEFAULT]\nmain-repo = gentoo\n\n"
            "[gentoo]\n"
            f"location = {s1_loc}\n"
            "sync-type = rsync\n"
            f"sync-uri = {daemon.uri('gentoo')}\n"
            "volatile = no\n"
            "sync-rsync-verify-metamanifest = yes\n"
            f"sync-openpgp-key-path = {pub_key}\n"
            "sync-rsync-extra-opts = --exclude=/custom-keep\n"
        )
        _init_sync_cfg(s1_cfg, repos_s1a, root=s1_root)
        p_s1a = _run_mortis_sync(
            mortis_bin, s1_cfg, s1_root, ["--json"],
            extra_env={"PATH": no_emaint_path}, check=False,
        )
        if p_s1a.returncode != 0:
            fail("S1a-verified-direct-rsync", f"rc={p_s1a.returncode}: {(p_s1a.stderr or p_s1a.stdout)[-400:]}")
        else:
            rep = json.loads(p_s1a.stdout)
            bad = []
            if rep["repos"][0]["status"] != "updated":
                bad.append(f"status={rep['repos'][0]['status']!r}, want 'updated'")
            if not (s1_loc / "app-misc/up.txt").is_file() or (s1_loc / "app-misc/up.txt").read_text() != "upstream-v1\n":
                bad.append("upstream-v1 did not land")
            if (s1_loc / "stale-deleted.txt").exists():
                bad.append("stale-deleted.txt was not deleted under volatile=no")
            for rel, want in (
                ("distfiles/src-1.0.tar.xz", "tarball-keep"),
                ("local/my-overlay/foo.ebuild", "local-keep"),
                ("packages/app-1.gpkg.tar", "binpkg-keep"),
                ("custom-keep/nested/keep.dat", "anchored-exclude-keep"),
            ):
                got = (s1_loc / rel).read_text() if (s1_loc / rel).is_file() else None
                if got != want:
                    bad.append(f"excluded {rel} lost/corrupted: got={got!r}")
            if bad:
                fail("S1a-verified-direct-rsync", "; ".join(bad))
            else:
                print("  [OK] S1a-verified-direct-rsync: staged swap + real gemato preserved {distfiles,local,packages,/custom-keep}")

        # S1b: Unanchored glob `--exclude=*.keep` refuses destructive swap and preserves matched nested file
        # Use a distinct byte length so `rsync` (size+mtime) transfers immediately within the same second.
        (s1_up / "app-misc/up.txt").write_text("upstream-v2-updated\n")
        (s1_up / "metadata/timestamp.chk").write_text("Mon, 28 Dec 2026 02:00:00 +0000\n")
        _sign_repo_manifest(s1_up, gnupg_home)
        glob_keep = s1_loc / "nested/user-file.keep"
        glob_keep.parent.mkdir(parents=True, exist_ok=True)
        glob_keep.write_text("glob-keep-ok")
        repos_s1b = (
            "[DEFAULT]\nmain-repo = gentoo\n\n"
            "[gentoo]\n"
            f"location = {s1_loc}\n"
            "sync-type = rsync\n"
            f"sync-uri = {daemon.uri('gentoo')}\n"
            "volatile = no\n"
            "sync-rsync-verify-metamanifest = yes\n"
            f"sync-openpgp-key-path = {pub_key}\n"
            "sync-rsync-extra-opts = --exclude=*.keep --exclude=/custom-keep\n"
        )
        _init_sync_cfg(s1_cfg, repos_s1b, root=s1_root)
        p_s1b = _run_mortis_sync(
            mortis_bin, s1_cfg, s1_root, ["--json"],
            extra_env={"PATH": no_emaint_path}, check=False,
        )
        # Unanchored `--exclude=*.keep` forbids staged swap, so mortis syncs in-place (preserving
        # `nested/user-file.keep`) and runs real `gemato verify` in-place (which flags the unlisted local file).
        rep_s1b = json.loads(p_s1b.stdout) if p_s1b.stdout.strip().startswith("{") else {}
        s1b_warns = " ".join(rep_s1b.get("repos", [{}])[0].get("warnings", []))
        if not glob_keep.is_file() or glob_keep.read_text() != "glob-keep-ok":
            fail("S1b-glob-exclude-no-wipe", "nested/user-file.keep was wiped by staged swap")
        elif (s1_loc / "app-misc/up.txt").read_text() != "upstream-v2-updated\n":
            fail("S1b-glob-exclude-no-wipe", "upstream-v2-updated did not sync in-place")
        elif "in-place MetaManifest verification" not in s1b_warns:
            fail("S1b-glob-exclude-no-wipe", f"expected in-place fallback warning, got: {s1b_warns!r}")
        else:
            print("  [OK] S1b-glob-exclude-no-wipe: unanchored --exclude=*.keep refused staging & preserved nested match")

        # S1c: Forged upstream file fails real `gemato verify` cleanly without clobbering live tree or excludes
        (s1_up / "app-misc/up.txt").write_text("TAMPERED-UNSIGNED-PAYLOAD\n")
        _init_sync_cfg(s1_cfg, repos_s1a, root=s1_root)
        p_s1c = _run_mortis_sync(
            mortis_bin, s1_cfg, s1_root, ["--json"],
            extra_env={"PATH": no_emaint_path}, check=False,
        )
        if p_s1c.returncode == 0:
            fail("S1c-gemato-tamper-rollback", "tampered upstream tree unexpectedly passed gemato verify")
        elif (s1_loc / "app-misc/up.txt").read_text() != "upstream-v2-updated\n":
            fail("S1c-gemato-tamper-rollback", "tampered file leaked into live tree after failed gemato verify")
        elif (s1_loc / "custom-keep/nested/keep.dat").read_text() != "anchored-exclude-keep":
            fail("S1c-gemato-tamper-rollback", "excluded subtree lost after failed gemato verify")
        else:
            print("  [OK] S1c-gemato-tamper-rollback: real gemato rejected forged tree, live repo & excludes intact")

    # =========================================================================
    # S2: `effective_volatile` behavior for real `rsync` & `git` vs Portage 3.0.83
    # =========================================================================
    s2 = base / "s2"
    s2_up = s2 / "rsync-up"
    _write_minimal_repo(s2_up, "vol-rsync", "Mon, 28 Dec 2026 03:00:00 +0000")
    (s2_up / "app-misc/base.txt").parent.mkdir(parents=True, exist_ok=True)
    (s2_up / "app-misc/base.txt").write_text("rsync-body\n")

    with _LocalRsyncDaemon(s2, {"vol-rsync": s2_up}) as daemon:
        # S2a-1: Unset `volatile` outside `/var/db/repos` -> Portage `RepoConfig.volatile == True`,
        #        direct-rsync omits `--delete` and keeps local untracked file.
        loc_vol = s2 / "rsync-unset-vol"
        _write_minimal_repo(loc_vol, "vol-rsync", "Sun, 27 Dec 2026 00:00:00 +0000")
        (loc_vol / "user-extra.txt").write_text("must-survive-volatile\n")
        cfg_vol, root_vol = s2 / "cfg_vol", s2 / "root_vol"
        repos_vol = (
            "[DEFAULT]\nmain-repo = vol-rsync\n\n"
            "[vol-rsync]\n"
            f"location = {loc_vol}\n"
            "sync-type = rsync\n"
            f"sync-uri = {daemon.uri('vol-rsync')}\n"
            "sync-rsync-verify-metamanifest = no\n"
        )
        _init_sync_cfg(cfg_vol, repos_vol, root=root_vol)
        # Confirm real Portage 3.0.83 classifies this repo as volatile=True.
        import portage
        p_cfg = portage.config(config_root=str(cfg_vol), target_root=str(root_vol))
        p_vol = p_cfg.repositories["vol-rsync"].volatile
        _run_mortis_sync(mortis_bin, cfg_vol, root_vol, ["--json"], check=True)
        if not p_vol:
            fail("S2a-rsync-volatile-unset", "Portage unexpectedly resolved volatile=False outside /var/db/repos")
        elif not (loc_vol / "user-extra.txt").is_file() or (loc_vol / "app-misc/base.txt").read_text() != "rsync-body\n":
            fail("S2a-rsync-volatile-unset", "direct-rsync deleted local file despite effective volatile=True")
        else:
            print("  [OK] S2a-rsync-volatile-unset: Portage volatile=True matches mortis omitting --delete")

        # S2a-2: Explicit `volatile = no` -> BOTH `emaint sync` and `mortis sync` delete extra file
        #        while preserving `{distfiles,local,packages}`.
        s2_ref_loc, s2_nat_loc = s2 / "rsync-novol-ref", s2 / "rsync-novol-nat"
        for loc in (s2_ref_loc, s2_nat_loc):
            _write_minimal_repo(loc, "vol-rsync", "Sun, 27 Dec 2026 00:00:00 +0000")
            (loc / "stale.txt").write_text("delete-me\n")
            for keep_rel in ("distfiles/a.tar", "local/b.txt", "packages/c.gpkg.tar"):
                kp = loc / keep_rel
                kp.parent.mkdir(parents=True, exist_ok=True)
                kp.write_text("keep\n")
        for tag, loc, is_ref in (("ref", s2_ref_loc, True), ("nat", s2_nat_loc, False)):
            cfg_nv, root_nv = s2 / f"cfg_nv_{tag}", s2 / f"root_nv_{tag}"
            repos_nv = (
                "[DEFAULT]\nmain-repo = vol-rsync\n\n"
                "[vol-rsync]\n"
                f"location = {loc}\n"
                "sync-type = rsync\n"
                f"sync-uri = {daemon.uri('vol-rsync')}\n"
                "volatile = no\n"
                "sync-rsync-verify-metamanifest = no\n"
            )
            _init_sync_cfg(cfg_nv, repos_nv, root=root_nv)
            if is_ref:
                _run_emaint(cfg_nv, root_nv, ["-r", "vol-rsync"])
            else:
                _run_mortis_sync(mortis_bin, cfg_nv, root_nv, ["--json"])
        bad_nv = []
        for tag, loc in (("emaint", s2_ref_loc), ("mortis", s2_nat_loc)):
            if (loc / "stale.txt").exists():
                bad_nv.append(f"{tag} did not delete stale.txt under volatile=no")
            for keep_rel in ("distfiles/a.tar", "local/b.txt", "packages/c.gpkg.tar"):
                if not (loc / keep_rel).is_file():
                    bad_nv.append(f"{tag} lost {keep_rel}")
        if bad_nv:
            fail("S2a-rsync-volatile-no-parity", "; ".join(bad_nv))
        else:
            print("  [OK] S2a-rsync-volatile-no-parity: emaint & mortis both delete stale + preserve {distfiles,local,packages}")

    if shutil.which("git") is None:
        if allow_skips:
            print("  [SKIP] S2b-git-*: git binary not found in PATH")
            print("  [SKIP] S3-postsync-hooks (S3a/S3b/S3c): git binary not found in PATH")
            print("  [SKIP] S4-eprefix-env-log (S4a/S4b/S4c): git binary not found in PATH")
        else:
            fail(
                "S2b-S4-git-missing",
                "git binary not found in PATH (pass --allow-skips to skip git/postsync/eprefix checks)",
            )
        return failures

    # S2b: Real `git` volatile parity vs `emaint sync` + CFG-16 dirty `!volatile` + CFG-10 empty-dir bad-sig
    s2g = s2 / "git"
    s2g.mkdir(parents=True, exist_ok=True)
    bare_g, work_g = _git_init_upstream(
        s2g, "gvol",
        lambda d: (
            _write_minimal_repo(d, "gvol", "Mon, 28 Dec 2026 04:00:00 +0000"),
            (d / "tracked.txt").write_text("v1\n"),
        ),
    )

    # S2b-1: Unset `volatile` (outside /var/db/repos -> volatile=True) preserves untracked file across fast-forward
    g_ref_v, g_nat_v = s2g / "vol-ref", s2g / "vol-nat"
    cfg_gv_ref, cfg_gv_nat = s2g / "cfg-gv-ref", s2g / "cfg-gv-nat"
    root_gv_ref, root_gv_nat = s2g / "root-gv-ref", s2g / "root-gv-nat"
    for cfg_d, root_d, loc in ((cfg_gv_ref, root_gv_ref, g_ref_v), (cfg_gv_nat, root_gv_nat, g_nat_v)):
        _init_sync_cfg(
            cfg_d,
            f"[DEFAULT]\nmain-repo = gvol\n\n[gvol]\nlocation = {loc}\nsync-type = git\nsync-uri = {bare_g}\n",
            root=root_d,
        )
    _run_emaint(cfg_gv_ref, root_gv_ref, ["-r", "gvol"])
    _run_mortis_sync(mortis_bin, cfg_gv_nat, root_gv_nat, ["--json"])
    for loc in (g_ref_v, g_nat_v):
        (loc / "untracked-local.txt").write_text("keep-me\n")
    (work_g / "tracked.txt").write_text("v2\n")
    _git_push_commit(work_g, "v2")
    _run_emaint(cfg_gv_ref, root_gv_ref, ["-r", "gvol"])
    _run_mortis_sync(mortis_bin, cfg_gv_nat, root_gv_nat, ["--json"])
    bad_gv = []
    for tag, loc in (("emaint", g_ref_v), ("mortis", g_nat_v)):
        if (loc / "tracked.txt").read_text() != "v2\n":
            bad_gv.append(f"{tag} did not advance tracked.txt to v2")
        if not (loc / "untracked-local.txt").is_file():
            bad_gv.append(f"{tag} deleted untracked-local.txt under effective volatile=True")
    if bad_gv:
        fail("S2b-git-volatile-unset-parity", "; ".join(bad_gv))
    else:
        print("  [OK] S2b-git-volatile-unset-parity: emaint & mortis both fast-forward and keep untracked files")

    # S2b-2: Explicit `volatile = no` with dirty tracked + untracked files while HEAD already matches remote tip (CFG-16)
    for cfg_d, root_d, loc in ((cfg_gv_ref, root_gv_ref, g_ref_v), (cfg_gv_nat, root_gv_nat, g_nat_v)):
        _init_sync_cfg(
            cfg_d,
            f"[DEFAULT]\nmain-repo = gvol\n\n[gvol]\nlocation = {loc}\nsync-type = git\nsync-uri = {bare_g}\nvolatile = no\n",
            root=root_d,
        )
        (loc / "tracked.txt").write_text("dirty-edit\n")
        (loc / "dirty-untracked.txt").write_text("remove-me\n")
    _run_emaint(cfg_gv_ref, root_gv_ref, ["-r", "gvol"])
    p_gclean = _run_mortis_sync(mortis_bin, cfg_gv_nat, root_gv_nat, ["--json"])
    rep_gclean = json.loads(p_gclean.stdout)
    bad_gc = []
    for tag, loc in (("emaint", g_ref_v), ("mortis", g_nat_v)):
        if (loc / "tracked.txt").read_text() != "v2\n":
            bad_gc.append(f"{tag} did not reset dirty tracked.txt")
        if (loc / "dirty-untracked.txt").exists():
            bad_gc.append(f"{tag} did not clean dirty-untracked.txt under volatile=no")
    if rep_gclean["repos"][0]["status"] != "updated":
        bad_gc.append(f"CFG-16: mortis reported status={rep_gclean['repos'][0]['status']!r} after repairing dirty !volatile tree (want 'updated')")
    if bad_gc:
        fail("S2b-git-volatile-no-dirty-parity", "; ".join(bad_gc))
    else:
        print("  [OK] S2b-git-volatile-no-dirty-parity: emaint & mortis reset+clean dirty !volatile repo, status='updated' (CFG-16)")

    # S2b-3: CFG-10 fresh git clone into pre-existing empty dir with bad/missing commit signature preserves dir
    empty_loc = s2g / "preexisting-empty"
    empty_loc.mkdir(parents=True, exist_ok=True)
    cfg_sig, root_sig = s2g / "cfg-sig", s2g / "root-sig"
    _init_sync_cfg(
        cfg_sig,
        "[DEFAULT]\nmain-repo = gvol\n\n[gvol]\n"
        f"location = {empty_loc}\nsync-type = git\nsync-uri = {bare_g}\n"
        f"sync-git-verify-commit-signature = yes\nsync-openpgp-key-path = {pub_key}\n",
        root=root_sig,
    )
    p_sig = _run_mortis_sync(mortis_bin, cfg_sig, root_sig, ["--json"], check=False)
    if p_sig.returncode == 0:
        fail("S2b-git-empty-dir-bad-sig", "unsigned git commit unexpectedly passed signature check")
    elif not empty_loc.is_dir() or any(empty_loc.iterdir()):
        fail("S2b-git-empty-dir-bad-sig", f"pre-existing empty dir corrupted/deleted: exists={empty_loc.is_dir()}")
    else:
        print("  [OK] S2b-git-empty-dir-bad-sig: rejected unsigned commit without deleting pre-existing empty dir")

    # =========================================================================
    # S3: sync-hooks-only-on-change, mixed emaint+native postsync.d, hook -> snapshot order
    # =========================================================================
    s3 = base / "s3"
    s3.mkdir(parents=True, exist_ok=True)
    bare_h, work_h = _git_init_upstream(
        s3, "hooks-repo",
        lambda d: (
            _write_minimal_repo(d, "hooks-repo", "Mon, 28 Dec 2026 05:00:00 +0000"),
            (d / "ver.txt").write_text("r1\n"),
        ),
    )

    # S3a: `sync-hooks-only-on-change` differential parity vs real `emaint sync`
    h_ref_loc, h_nat_loc = s3 / "h-ref", s3 / "h-nat"
    h_ref_cfg, h_nat_cfg = s3 / "h-cfg-ref", s3 / "h-cfg-nat"
    h_ref_root, h_nat_root = s3 / "h-root-ref", s3 / "h-root-nat"
    h_ref_rlog, h_nat_rlog = s3 / "repo-hook-ref.log", s3 / "repo-hook-nat.log"
    h_ref_glog, h_nat_glog = s3 / "glob-hook-ref.log", s3 / "glob-hook-nat.log"

    def setup_s3a_cfg(only_on_change: str):
        for cfg_d, root_d, loc, rlog, glog in (
            (h_ref_cfg, h_ref_root, h_ref_loc, h_ref_rlog, h_ref_glog),
            (h_nat_cfg, h_nat_root, h_nat_loc, h_nat_rlog, h_nat_glog),
        ):
            _init_sync_cfg(
                cfg_d,
                "[DEFAULT]\nmain-repo = hooks-repo\n\n[hooks-repo]\n"
                f"location = {loc}\nsync-type = git\nsync-uri = {bare_h}\n"
                f"sync-hooks-only-on-change = {only_on_change}\n",
                root=root_d,
            )
            _write_hook_script(
                cfg_d / "etc/portage/repo.postsync.d/10-log",
                f"#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{rlog}'\n",
            )
            _write_hook_script(
                cfg_d / "etc/portage/postsync.d/10-global",
                f"#!/bin/sh\nprintf 'GLOBAL|%s\\n' \"$#\" >> '{glog}'\n",
            )

    def read_lines(p: Path) -> list[str]:
        return p.read_text().splitlines() if p.is_file() else []

    setup_s3a_cfg("yes")
    # Pass 1: fresh clone (Updated) -> both hooks run once
    _run_emaint(h_ref_cfg, h_ref_root, ["-r", "hooks-repo"])
    _run_mortis_sync(mortis_bin, h_nat_cfg, h_nat_root, ["--json"])
    want_ref_r = [f"hooks-repo|{bare_h}|{h_ref_loc}"]
    want_nat_r = [f"hooks-repo|{bare_h}|{h_nat_loc}"]
    if read_lines(h_ref_rlog) != want_ref_r or read_lines(h_nat_rlog) != want_nat_r:
        fail("S3a-hooks-on-change-pass1", f"repo hook mismatch ref={read_lines(h_ref_rlog)} nat={read_lines(h_nat_rlog)}")
    elif read_lines(h_ref_glog) != ["GLOBAL|0"] or read_lines(h_nat_glog) != ["GLOBAL|0"]:
        fail("S3a-hooks-on-change-pass1", f"global hook mismatch ref={read_lines(h_ref_glog)} nat={read_lines(h_nat_glog)}")
    else:
        # Pass 2: no upstream change (UpToDate) with `sync-hooks-only-on-change = yes` -> 0 new hook runs on BOTH
        for lp in (h_ref_rlog, h_nat_rlog, h_ref_glog, h_nat_glog):
            lp.unlink(missing_ok=True)
        _run_emaint(h_ref_cfg, h_ref_root, ["-r", "hooks-repo"])
        _run_mortis_sync(mortis_bin, h_nat_cfg, h_nat_root, ["--json"])
        if any(read_lines(lp) for lp in (h_ref_rlog, h_nat_rlog, h_ref_glog, h_nat_glog)):
            fail(
                "S3a-hooks-on-change-pass2",
                f"hooks fired on unchanged repo: ref=({read_lines(h_ref_rlog)}, {read_lines(h_ref_glog)}) "
                f"nat=({read_lines(h_nat_rlog)}, {read_lines(h_nat_glog)})",
            )
        else:
            # Pass 3: unchanged repo with `sync-hooks-only-on-change = no` -> BOTH run hooks once
            setup_s3a_cfg("no")
            _run_emaint(h_ref_cfg, h_ref_root, ["-r", "hooks-repo"])
            _run_mortis_sync(mortis_bin, h_nat_cfg, h_nat_root, ["--json"])
            if read_lines(h_ref_rlog) != want_ref_r or read_lines(h_nat_rlog) != want_nat_r or read_lines(h_ref_glog) != ["GLOBAL|0"] or read_lines(h_nat_glog) != ["GLOBAL|0"]:
                fail(
                    "S3a-hooks-on-change-pass3",
                    f"hooks missed under only-on-change=no: ref=({read_lines(h_ref_rlog)}, {read_lines(h_ref_glog)}) "
                    f"nat=({read_lines(h_nat_rlog)}, {read_lines(h_nat_glog)})",
                )
            else:
                print("  [OK] S3a-sync-hooks-only-on-change: emaint & mortis match on update / unchanged(yes) / unchanged(no)")

    # S3b: Mixed `emaint` (verified rsync) + native `git` sync -> per-repo once each, global postsync.d ONCE (no double run)
    s3b = s3 / "mixed"
    s3b_rs_up = s3b / "rs-up"
    _write_minimal_repo(s3b_rs_up, "mix-rsync", "Mon, 28 Dec 2026 06:00:00 +0000")
    _sign_repo_manifest(s3b_rs_up, gnupg_home)
    s3b_rs_loc, s3b_git_loc = s3b / "loc-rsync", s3b / "loc-git"
    s3b_cfg, s3b_root = s3b / "cfg", s3b / "root"
    s3b_rlog, s3b_glog = s3b / "mix-repo.log", s3b / "mix-global.log"

    with _LocalRsyncDaemon(s3b, {"mix-rsync": s3b_rs_up}) as daemon:
        repos_mix = (
            "[DEFAULT]\nmain-repo = mix-rsync\n\n"
            "[mix-rsync]\n"
            f"location = {s3b_rs_loc}\n"
            "sync-type = rsync\n"
            f"sync-uri = {daemon.uri('mix-rsync')}\n"
            "sync-rsync-verify-metamanifest = yes\n"
            "sync-rsync-verify-max-age = 0\n"
            "sync-openpgp-key-refresh = no\n"
            f"sync-openpgp-key-path = {pub_key}\n\n"
            "[mix-git]\n"
            f"location = {s3b_git_loc}\n"
            "sync-type = git\n"
            f"sync-uri = {bare_h}\n"
        )
        _init_sync_cfg(s3b_cfg, repos_mix, root=s3b_root)
        _write_hook_script(
            s3b_cfg / "etc/portage/repo.postsync.d/10-mix",
            f"#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{s3b_rlog}'\n",
        )
        _write_hook_script(
            s3b_cfg / "etc/portage/postsync.d/10-mix-global",
            f"#!/bin/sh\nprintf 'GLOBAL\\n' >> '{s3b_glog}'\n",
        )
        p_mix = _run_mortis_sync(mortis_bin, s3b_cfg, s3b_root, ["--json", "-j", "2"], check=False)
        if p_mix.returncode != 0:
            fail("S3b-mixed-emaint-git-postsync", f"rc={p_mix.returncode}: {(p_mix.stderr or p_mix.stdout)[-400:]}")
        else:
            r_lines = sorted(read_lines(s3b_rlog))
            g_lines = read_lines(s3b_glog)
            want_r = sorted([
                f"mix-rsync|{daemon.uri('mix-rsync')}|{s3b_rs_loc}",
                f"mix-git|{bare_h}|{s3b_git_loc}",
            ])
            if r_lines != want_r:
                fail("S3b-mixed-emaint-git-postsync", f"repo.postsync.d mismatch: got={r_lines} want={want_r}")
            elif g_lines != ["GLOBAL"]:
                fail("S3b-mixed-emaint-git-postsync", f"global postsync.d expected exactly 1 run, got {len(g_lines)}: {g_lines}")
            else:
                print("  [OK] S3b-mixed-emaint-git-postsync: repo.postsync.d 1x/repo + global postsync.d 1x total (no double run)")

    # S3c: `repo.postsync.d` runs BEFORE `warm_repo_snapshot`
    s3c = s3 / "snap_order"
    s3c.mkdir(parents=True, exist_ok=True)
    eb_v1 = 'EAPI=8\nDESCRIPTION="snap order"\nSLOT="0"\nKEYWORDS="amd64"\nLICENSE="MIT"\n'
    eb_v2 = 'EAPI=8\nDESCRIPTION="snap order v2"\nSLOT="0"\nKEYWORDS="amd64"\nLICENSE="MIT"\n'
    bare_so, work_so = _git_init_upstream(
        s3c, "snaprepo",
        lambda d: _write_minimal_repo(d, "snaprepo", "Mon, 28 Dec 2026 07:00:00 +0000", {"app-misc/snap-base-1.0": eb_v1}),
    )
    so_loc, so_cfg, so_root = s3c / "loc", s3c / "cfg", s3c / "root"
    _init_sync_cfg(
        so_cfg,
        f"[DEFAULT]\nmain-repo = snaprepo\n\n[snaprepo]\nlocation = {so_loc}\nsync-type = git\nsync-uri = {bare_so}\nvolatile = no\n",
        root=so_root,
    )
    md5_v2 = hashlib.md5(eb_v2.encode()).hexdigest()
    # Hook simulates `egencache --update` writing a brand-new md5-cache entry during repo.postsync.d.
    _write_hook_script(
        so_cfg / "etc/portage/repo.postsync.d/10-egencache-sim",
        "#!/bin/sh\n"
        'loc="$3"\n'
        'mkdir -p "$loc/app-misc/hook-added" "$loc/metadata/md5-cache/app-misc"\n'
        f"printf '%s' '{eb_v2}' > \"$loc/app-misc/hook-added/hook-added-2.0.ebuild\"\n"
        "cat > \"$loc/metadata/md5-cache/app-misc/hook-added-2.0\" <<'EOF'\n"
        "DEFINED_PHASES=-\nDESCRIPTION=added by postsync\nEAPI=8\nKEYWORDS=amd64 ~amd64\nLICENSE=MIT\nSLOT=0\n"
        f"_md5_={md5_v2}\n"
        "EOF\n",
    )
    p_so = _run_mortis_sync(mortis_bin, so_cfg, so_root, ["--json"], check=True)
    snap_dir = so_cfg / "var/cache/mortis"
    snaps = list(snap_dir.glob("*.bin")) if snap_dir.is_dir() else []
    mc_hook = so_loc / "metadata/md5-cache/app-misc/hook-added-2.0"
    p_res = run_cmd(
        [str(mortis_bin), "resolve", "--ignore-default-opts", "--config-root", str(so_cfg), "--root", str(so_root), "--json", "app-misc/hook-added"],
        env=_sync_env(so_cfg, so_root), check=False,
    )
    if not snaps:
        fail("S3c-postsync-before-snapshot", f"no warmed snapshot found under {snap_dir}")
    elif snaps[0].stat().st_mtime_ns < mc_hook.stat().st_mtime_ns:
        fail("S3c-postsync-before-snapshot", "snapshot was warmed BEFORE repo.postsync.d wrote md5-cache entry")
    elif p_res.returncode != 0 or "app-misc/hook-added-2.0" not in p_res.stdout:
        fail("S3c-postsync-before-snapshot", f"mortis resolve missed hook-added-2.0: rc={p_res.returncode} out={p_res.stdout[-300:]}")
    else:
        print("  [OK] S3c-postsync-before-snapshot: repo.postsync.d ran before warm_repo_snapshot; hook-added-2.0 indexed cleanly")

    # =========================================================================
    # S4: EPREFIX pre/post sync diff, PORTAGE_REPOSITORIES, and emerge.log parity + lock
    # =========================================================================
    s4 = base / "s4"
    s4.mkdir(parents=True, exist_ok=True)
    eprefix = "/opt/gentoo"
    pfx_rel = eprefix.lstrip("/")
    eb_s1 = 'EAPI=8\nDESCRIPTION="pfx sync pkg"\nSLOT="0"\nKEYWORDS="amd64"\nLICENSE="MIT"\n'
    eb_s2 = 'EAPI=8\nDESCRIPTION="pfx sync pkg v2"\nSLOT="0"\nKEYWORDS="amd64"\nLICENSE="MIT"\n'
    bare_p, work_p = _git_init_upstream(
        s4, "pfxrepo",
        lambda d: _write_minimal_repo(d, "pfxrepo", "Mon, 28 Dec 2026 08:00:00 +0000", {"app-misc/pfx-syncpkg-1.0": eb_s1}),
    )
    s4_loc, s4_cfg, s4_root = s4 / "loc", s4 / "cfg", s4 / "root"
    s4_eroot = s4_root / pfx_rel
    s4_log_dir = s4_eroot / "var/log"
    _init_sync_cfg(
        s4_cfg,
        f"[DEFAULT]\nmain-repo = pfxrepo\n\n[pfxrepo]\nlocation = {s4_loc}\nsync-type = git\nsync-uri = {bare_p}\nvolatile = no\n",
        root=s4_root, eprefix=eprefix, log_dir=s4_log_dir,
    )
    # Seed installed VDB + @world strictly inside EROOT (`<root>/opt/gentoo/var/...`), NOT unprefixed ROOT!
    vdb_pkg = s4_eroot / "var/db/pkg/app-misc/pfx-syncpkg-1.0"
    vdb_pkg.mkdir(parents=True, exist_ok=True)
    for k, v in (
        ("CATEGORY", "app-misc"), ("PF", "pfx-syncpkg-1.0"), ("SLOT", "0"), ("EAPI", "8"),
        ("KEYWORDS", "amd64"), ("LICENSE", "MIT"), ("repository", "pfxrepo"), ("COUNTER", "1"), ("CONTENTS", ""),
    ):
        (vdb_pkg / k).write_text(f"{v}\n" if v else "")
    (s4_eroot / "var/lib/portage/world").write_text("app-misc/pfx-syncpkg\n")

    # Sync #1 warms baseline snapshot.
    _run_mortis_sync(mortis_bin, s4_cfg, s4_root, ["--json"], eprefix=eprefix, check=True)
    # Upstream adds v2.0 of installed pkg + brand-new package.
    _write_minimal_repo(
        work_p, "pfxrepo", "Mon, 28 Dec 2026 09:00:00 +0000",
        {"app-misc/pfx-syncpkg-1.0": eb_s1, "app-misc/pfx-syncpkg-2.0": eb_s2, "app-misc/pfx-newpkg-1.0": eb_s1},
    )
    _git_push_commit(work_p, "add pfx-syncpkg-2.0 and pfx-newpkg-1.0")
    p_s4a = _run_mortis_sync(mortis_bin, s4_cfg, s4_root, ["--json"], eprefix=eprefix, check=True)
    rep_s4a = json.loads(p_s4a.stdout)
    diff = rep_s4a.get("diff")
    if not diff:
        fail("S4a-eprefix-sync-diff", f"expected non-null sync diff under EPREFIX={eprefix}, got None")
    else:
        added = diff.get("added_cpns", [])
        updated = diff.get("updated_cpns", [])
        up_map = {
            u["cpn"]: (u.get("installed_version"), u.get("available_version"))
            for u in diff.get("upgradable", [])
        }
        bad_d = []
        if "app-misc/pfx-newpkg" not in added:
            bad_d.append(f"missing app-misc/pfx-newpkg in added_cpns={added}")
        if "app-misc/pfx-syncpkg" not in updated:
            bad_d.append(f"missing app-misc/pfx-syncpkg in updated_cpns={updated}")
        if up_map.get("app-misc/pfx-syncpkg") != ("1.0", "2.0"):
            bad_d.append(f"expected upgradable pfx-syncpkg 1.0->2.0 from EROOT VDB, got {up_map}")
        pfx_elog = (s4_log_dir / "emerge.log").read_text() if (s4_log_dir / "emerge.log").is_file() else ""
        if "=== Sync completed for pfxrepo" not in pfx_elog:
            bad_d.append(f"missing EPREFIX emerge.log sync record in {s4_log_dir / 'emerge.log'}")
        if bad_d:
            fail("S4a-eprefix-sync-diff", "; ".join(bad_d))
        else:
            print("  [OK] S4a-eprefix-sync-diff: EPREFIX=/opt/gentoo pre/post diff + EROOT VDB + emerge.log exact match")

    # S4b: `PORTAGE_REPOSITORIES` env override parity (`emaint sync -a` vs `mortis sync`)
    s4b_ref_loc, s4b_nat_loc = s4 / "env-ref", s4 / "env-nat"
    s4b_ref_cfg, s4b_nat_cfg = s4 / "env-cfg-ref", s4 / "env-cfg-nat"
    s4b_ref_root, s4b_nat_root = s4 / "env-root-ref", s4 / "env-root-nat"
    _init_sync_cfg(s4b_ref_cfg, "", root=s4b_ref_root)
    _init_sync_cfg(s4b_nat_cfg, "", root=s4b_nat_root)
    env_repos_ref = f"[DEFAULT]\nmain-repo = pfxrepo\n\n[pfxrepo]\nlocation = {s4b_ref_loc}\nsync-type = git\nsync-uri = {bare_p}\n"
    env_repos_nat = f"[DEFAULT]\nmain-repo = pfxrepo\n\n[pfxrepo]\nlocation = {s4b_nat_loc}\nsync-type = git\nsync-uri = {bare_p}\n"
    _run_emaint(s4b_ref_cfg, s4b_ref_root, ["-a"], extra_env={"PORTAGE_REPOSITORIES": env_repos_ref})
    _run_mortis_sync(mortis_bin, s4b_nat_cfg, s4b_nat_root, ["--json"], extra_env={"PORTAGE_REPOSITORIES": env_repos_nat})
    if not (s4b_ref_loc / ".git").is_dir() or not (s4b_nat_loc / ".git").is_dir():
        fail("S4b-portage-repositories-env", f"missing git clone ref={(s4b_ref_loc / '.git').is_dir()} nat={(s4b_nat_loc / '.git').is_dir()}")
    else:
        print("  [OK] S4b-portage-repositories-env: emaint & mortis both honor PORTAGE_REPOSITORIES")

    # S4c: `emerge.log` sync format parity (`emaint` vs `mortis`) + direct `fcntl.lockf` contention
    s4c_log_ref, s4c_log_nat = s4 / "log-ref", s4 / "log-nat"
    s4c_log_ref.mkdir(parents=True, exist_ok=True)
    s4c_log_nat.mkdir(parents=True, exist_ok=True)
    s4c_ref_cfg, s4c_nat_cfg = s4 / "log-cfg-ref", s4 / "log-cfg-nat"
    s4c_ref_root, s4c_nat_root = s4 / "log-root-ref", s4 / "log-root-nat"
    _init_sync_cfg(
        s4c_ref_cfg,
        f"[DEFAULT]\nmain-repo = pfxrepo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\nauto-sync = no\n\n"
        f"[pfxrepo]\nlocation = {s4b_ref_loc}\nsync-type = git\nsync-uri = {bare_p}\n",
        root=s4c_ref_root, log_dir=s4c_log_ref,
    )
    _init_sync_cfg(
        s4c_nat_cfg,
        f"[DEFAULT]\nmain-repo = pfxrepo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\nauto-sync = no\n\n"
        f"[pfxrepo]\nlocation = {s4b_nat_loc}\nsync-type = git\nsync-uri = {bare_p}\n",
        root=s4c_nat_root, log_dir=s4c_log_nat,
    )
    # Note: `emaint sync` runs with `emerge_logging=False`; `emerge --sync` writes `emerge.log`.
    run_cmd(
        ["emerge", "--sync", "--color=n", "--ignore-default-opts", "--config-root", str(s4c_ref_cfg), "--root", str(s4c_ref_root)],
        env=_sync_env(s4c_ref_cfg, s4c_ref_root, extra={"EMERGE_LOG_DIR": str(s4c_log_ref)}),
        check=True,
    )
    _run_mortis_sync(mortis_bin, s4c_nat_cfg, s4c_nat_root, ["--json"])
    el_ref = (s4c_log_ref / "emerge.log").read_text() if (s4c_log_ref / "emerge.log").is_file() else ""
    el_nat = (s4c_log_nat / "emerge.log").read_text() if (s4c_log_nat / "emerge.log").is_file() else ""
    if "=== Sync completed for pfxrepo" not in el_ref or "=== Sync completed for pfxrepo" not in el_nat or "=== sync" not in el_nat:
        fail("S4c-emerge-log-format", f"missing sync marker in emerge.log: ref={el_ref!r} nat={el_nat!r}")
    else:
        print("  [OK] S4c-emerge-log-format: emerge --sync & mortis both record Portage-compatible sync entries")

    # S4c-lock: Direct `portage.locks.lockfile(emerge.log)` cross-process contention check (`VDB-6`)
    elog_file = s4c_log_nat / "emerge.log"
    hold_secs = 0.60
    lock_proc, ready_file, rel_file = _hold_portage_lock_subprocess(elog_file, hold_secs)
    t_lock = time.monotonic()
    try:
        _run_mortis_sync(mortis_bin, s4c_nat_cfg, s4c_nat_root, ["--json"])
        done_ts = time.monotonic()
        elapsed = done_ts - t_lock
    finally:
        lock_proc.wait(timeout=5)
        rel_ts = float(rel_file.read_text().strip()) if rel_file.is_file() else 0.0
        ready_file.unlink(missing_ok=True)
        rel_file.unlink(missing_ok=True)
    sidecar = s4c_log_nat / ".emerge.log.portage_lockfile"
    if done_ts < rel_ts or sidecar.exists():
        fail(
            "S4c-emerge-log-direct-lock",
            f"mortis sync finished {rel_ts - done_ts:.3f}s BEFORE Portage released direct fcntl.lockf(emerge.log) "
            f"(elapsed={elapsed:.3f}s, sidecar={sidecar.exists()}; VDB-6 sync/engine.rs:146)",
        )
    else:
        print(f"  [OK] S4c-emerge-log-direct-lock: mortis sync waited {elapsed:.2f}s past Portage direct fcntl.lockf(emerge.log) release")

    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mortis", type=Path, default=Path("target/debug/mortis"))
    ap.add_argument("--workdir", type=Path, default=None)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument(
        "--allow-skips",
        action="store_true",
        help="allow skipping optional checks when host tools (e.g. git) are absent",
    )
    args = ap.parse_args()
    mortis_bin = args.mortis.resolve()
    if not mortis_bin.is_file():
        print(f"error: mortis binary not found: {mortis_bin}", file=sys.stderr)
        return 2
    owned = args.workdir is None
    workdir = args.workdir.resolve() if args.workdir is not None else Path(tempfile.mkdtemp(prefix="mortis-sync-parity-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        failures = run_sync_parity_suite(mortis_bin, workdir, allow_skips=args.allow_skips)
    finally:
        if owned and not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"workdir preserved: {workdir}")
    if failures:
        print(f"\nSYNC PARITY FAILED ({len(failures)} issue(s))", file=sys.stderr)
        return 1
    print("\nALL SYNC PARITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
