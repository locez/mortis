#!/usr/bin/env python3
"""Deep mortis-merge differential parity tests (T6-T10) against real Portage (`emerge -1` / `emerge -C`).

Covers the remaining silent-drift surfaces of `crates/mortis-merge`:
- T6: `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` / `CONFIG_PROTECT="-*"`, ConfMem dedup,
      mode-only update, and file->symlink transition under protection (`protect.rs`)
- T7: `collision-protect` vs `protect-owned` + `COLLISION_IGNORE`, cross-SLOT collision,
      RO dirs (`0555`) & RO files (`0444`), FIFOs, GNU longname/longlink (>140B paths),
      special filenames (quotes/brackets/spaces), all 4 GPKG codecs (`zst`/`xz_bcj`/`bz2`/`gz`)
- T8: Genuine `split-usr` layout (`/lib64` & `/usr/lib64` distinct) + ELF `DT_RUNPATH=$ORIGIN`
      + `/etc/ld.so.conf.d/*.conf` + multi-dir `preserved-libs` preserve & reclaim
- T9: `finalize.rs` — `/etc/env.d` (`env-update` -> `/etc/profile.env` & `/etc/ld.so.conf`)
      and `/usr/share/info/*.info.gz` (`install-info` -> `/usr/share/info/dir`) install/upgrade/unmerge
- T10: `INSTALL_MASK` negation (`-/path`) + `nodoc`/`noman`/`noinfo`, `PKG_INSTALL_MASK` during
      `FEATURES=buildpkg`, and `/etc/portage/env` + `package.env` `post_pkg_preinst`/`post_pkg_postinst`
"""

import gzip
import os
import shutil
import stat
import tarfile
from pathlib import Path

from parity_extra import portage_nonroot_env, run_cmd
from parity_merge_torture import _build_pkg, _write_cfg


def init_split_usr_root(root: Path):
    """Initialize a genuine non-merged-usr (`split-usr`) root filesystem."""
    for d in (
        "bin", "sbin", "lib", "lib64",
        "usr/bin", "usr/sbin", "usr/lib", "usr/lib64",
        "etc/env.d",
        "var/db/pkg", "var/lib/portage", "var/cache/edb",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/env.d/00basic").write_text('LDPATH="/lib64:/usr/lib64:/lib:/usr/lib"\nINFOPATH="/usr/share/info"\n')
    (root / "etc/env.d/99custom").write_text('LDPATH="/opt/custom/lib64"\n')
    (root / "etc/ld.so.conf").write_text("/lib64\n/usr/lib64\n/lib\n/usr/lib\n/opt/custom/lib64\n")


def _build_pkg_custom(
    pkgdir: Path,
    helpers: dict,
    cat: str,
    pf: str,
    slot: str,
    img_entries: list,
    *,
    codec: str = "zst",
    tar_format: int = tarfile.PAX_FORMAT,
    eapi: str = "8",
    restrict: str = "",
    needed2: str = "",
    provides: str = "",
    requires: str = "",
):
    rel = Path(helpers["cpv_to_cp"](f"{cat}/{pf}")) / f"{pf}-1.gpkg.tar"
    dest = pkgdir / rel
    size_sum = sum(len(e[3]) for e in img_entries if e[0] == "file")
    env_bz2 = helpers["xform_bytes"](f'declare -x EAPI="{eapi}"\n'.encode(), ["bzip2", "-1", "-c"])
    meta_kv = [
        ("CATEGORY", cat), ("PF", pf), ("SLOT", slot), ("EAPI", eapi),
        ("KEYWORDS", "amd64"), ("LICENSE", "MIT"), ("DEFINED_PHASES", "-"),
        ("BUILD_ID", "1"), ("BUILD_TIME", "1700000000"), ("CHOST", "x86_64-pc-linux-gnu"),
        ("SIZE", str(size_sum)), ("repository", "gentoo"),
    ]
    if restrict:
        meta_kv.append(("RESTRICT", restrict))
    meta = [
        ("file", f"metadata/{k}", 0o644, f"{v}\n".encode()) for k, v in meta_kv
    ] + [
        ("file", "metadata/NEEDED.ELF.2", 0o644, needed2.encode()),
        ("file", "metadata/PROVIDES", 0o644, provides.encode()),
        ("file", "metadata/REQUIRES", 0o644, requires.encode()),
        ("file", "metadata/environment.bz2", 0o644, env_bz2),
        ("file", f"metadata/{pf}.ebuild", 0o644, f'EAPI={eapi}\nSLOT="{slot}"\nKEYWORDS="amd64"\n'.encode()),
    ]
    helpers["build_gpkg"](
        dest,
        f"{pf}-1",
        helpers["make_tar_bytes"](meta),
        helpers["make_tar_bytes"](img_entries, tar_format=tar_format),
        codec,
    )
    base_meta = {
        "CPV": f"{cat}/{pf}", "EAPI": eapi, "SLOT": slot, "BUILD_ID": "1", "DEFINED_PHASES": "-",
        "PROVIDES": provides.strip(), "REQUIRES": requires.strip(),
    }
    if restrict:
        base_meta["RESTRICT"] = restrict
    return (base_meta, rel, dest)


def _setup_deep_overlay(overlay: Path):
    (overlay / "profiles").mkdir(parents=True, exist_ok=True)
    (overlay / "metadata").mkdir(parents=True, exist_ok=True)
    (overlay / "profiles/repo_name").write_text("deep-ov\n")
    (overlay / "profiles/categories").write_text("app-misc\n")
    (overlay / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\nsign-manifests = false\n")

    # T7c: source ebuilds creating a named FIFO (Portage gpkg.py rejects FIFOs in GPKGs via isdev())
    fdir = overlay / "app-misc/deep-fifo"
    fdir.mkdir(parents=True, exist_ok=True)
    for ver, mode in (("1.0", "0640"), ("2.0", "0600")):
        (fdir / f"deep-fifo-{ver}.ebuild").write_text(
            f'EAPI=8\nDESCRIPTION="FIFO merge parity"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
            'LICENSE="MIT"\nS="${WORKDIR}"\n'
            'src_install() {\n'
            '\tdodir /usr/share/deep-fifo\n'
            f'\tmkfifo -m {mode} "${{ED}}/usr/share/deep-fifo/pipe.fifo" || die\n'
            '}\n'
        )

    # T10b: source ebuild with files targeted by PKG_INSTALL_MASK
    pim = overlay / "app-misc/deep-pim"
    pim.mkdir(parents=True, exist_ok=True)
    (pim / "deep-pim-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="PKG_INSTALL_MASK test"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/stripped /usr/share/kept\n'
        '\techo "drop-me" > "${ED}/usr/share/stripped/junk.txt" || die\n'
        '\techo "keep-me" > "${ED}/usr/share/kept/ok.txt" || die\n'
        '}\n'
    )

    # T10c: source ebuild with package.env variable override + per-package /etc/portage/env/<cat>/<pkg> bashrc hooks
    penv = overlay / "app-misc/deep-penv"
    penv.mkdir(parents=True, exist_ok=True)
    (penv / "deep-penv-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="package.env + per-pkg bashrc hook test"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/deep-penv /usr/share/env-masked\n'
        '\techo "base-payload" > "${ED}/usr/share/deep-penv/base.txt" || die\n'
        '\techo "masked-by-package-env" > "${ED}/usr/share/env-masked/drop.txt" || die\n'
        '}\n'
    )

    # T11b: EAPI 8 vs EAPI 9 `${D}` symlink rewriting (`eapi_rewrites_symlinks`)
    for eapi_v in ("8", "9"):
        sdir = overlay / f"app-misc/deep-sym-eapi{eapi_v}"
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / f"deep-sym-eapi{eapi_v}-1.0.ebuild").write_text(
            f'EAPI={eapi_v}\nDESCRIPTION="EAPI {eapi_v} D-symlink rewrite test"\nSLOT="0"\n'
            'KEYWORDS="amd64 ~amd64"\nLICENSE="MIT"\nS="${WORKDIR}"\n'
            'src_install() {\n'
            f'\tdodir /usr/share/sym{eapi_v}\n'
            f'\techo "ok" > "${{ED}}/usr/share/sym{eapi_v}/real.txt" || die\n'
            f'\tln -s "${{ED}}/usr/share/sym{eapi_v}/real.txt" "${{ED}}/usr/share/sym{eapi_v}/abs.link" || die\n'
            '}\n'
        )

    # T11c: EAPI 8 IDEPEND merge-order verification
    itool = overlay / "app-misc/deep-itool"
    itool.mkdir(parents=True, exist_ok=True)
    (itool / "deep-itool-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="IDEPEND helper tool"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/deep-itool\n'
        '\techo "tool-ready" > "${ED}/usr/share/deep-itool/ready.txt" || die\n'
        '}\n'
    )
    icons = overlay / "app-misc/deep-iconsumer"
    icons.mkdir(parents=True, exist_ok=True)
    (icons / "deep-iconsumer-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="IDEPEND consumer"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nIDEPEND="app-misc/deep-itool"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/deep-iconsumer\n'
        '\techo "consumer" > "${ED}/usr/share/deep-iconsumer/ok.txt" || die\n'
        '}\n'
        'pkg_postinst() {\n'
        '\t[[ -f "${EROOT}/usr/share/deep-itool/ready.txt" ]] || die "IDEPEND not merged before consumer postinst"\n'
        '\techo "verified-idepend" > "${EROOT}/usr/share/deep-iconsumer/idepend-checked.txt" || die\n'
        '}\n'
    )

    # T17c (M-06): zero-hook source ebuild merged with `-binpkg-dostrip -binpkg-docompress`
    snostrip = overlay / "app-misc/deep-src-nostrip"
    snostrip.mkdir(parents=True, exist_ok=True)
    (snostrip / "deep-src-nostrip-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="source build with -binpkg-dostrip"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/deep-src-nostrip\n'
        '\techo "src-nostrip-ok" > "${ED}/usr/share/deep-src-nostrip/ok.txt" || die\n'
        '}\n'
    )

    # T17d (M-09): source ebuild WITH pkg_preinst() to verify VDB/INSTALL_MASK persistence
    m09dir = overlay / "app-misc/deep-m09-preinst"
    m09dir.mkdir(parents=True, exist_ok=True)
    (m09dir / "deep-m09-preinst-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="INSTALL_MASK VDB with pkg_preinst"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/m09-drop /usr/share/m09-keep\n'
        '\techo "drop" > "${ED}/usr/share/m09-drop/junk.txt" || die\n'
        '\techo "keep" > "${ED}/usr/share/m09-keep/ok.txt" || die\n'
        '}\n'
        'pkg_preinst() {\n'
        '\t: # non-empty preinst hook\n'
        '}\n'
    )

    # T17e (#43 / E3-01): EAPI 8 source package exercising all 6 lifecycle hooks under LC_ALL=C.UTF-8
    lcdir = overlay / "app-misc/deep-lcall"
    lcdir.mkdir(parents=True, exist_ok=True)
    for ver in ("1.0", "2.0"):
        (lcdir / f"deep-lcall-{ver}.ebuild").write_text(
            f'EAPI=8\nDESCRIPTION="LC_ALL=C.UTF-8 lifecycle hooks v{ver}"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
            'LICENSE="MIT"\nS="${WORKDIR}"\n'
            'pkg_pretend() { :; }\n'
            'pkg_setup() { :; }\n'
            'src_install() {\n'
            '\tdodir /usr/share/deep-lcall\n'
            f'\techo "v{ver}" > "${{ED}}/usr/share/deep-lcall/ver.txt" || die\n'
            '}\n'
            'pkg_preinst() { :; }\n'
            f'pkg_postinst() {{ echo "postinst-{ver}" >> "${{EROOT}}/usr/share/deep-lcall/hooks.log" || die; }}\n'
            f'pkg_prerm() {{ echo "prerm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall/hooks.log" || die; }}\n'
            f'pkg_postrm() {{ echo "postrm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall/hooks.log" || die; }}\n'
        )
    lcbin = overlay / "app-misc/deep-lcall-bin"
    lcbin.mkdir(parents=True, exist_ok=True)
    for ver in ("1.0", "2.0"):
        (lcbin / f"deep-lcall-bin-{ver}.ebuild").write_text(
            f'EAPI=8\nDESCRIPTION="LC_ALL=C.UTF-8 binpkg hooks v{ver}"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
            'LICENSE="MIT"\nS="${WORKDIR}"\n'
            'pkg_pretend() { :; }\n'
            'pkg_setup() { :; }\n'
            'pkg_preinst() { :; }\n'
            f'pkg_postinst() {{ echo "bin-postinst-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
            f'pkg_prerm() {{ echo "bin-prerm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
            f'pkg_postrm() {{ echo "bin-postrm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
        )


def _make_info_gz(entry_desc: str) -> bytes:
    body = (
        "This is torture-doc.info, produced for mortis parity testing.\n\n"
        "INFO-DIR-SECTION Miscellaneous\n"
        "START-INFO-DIR-ENTRY\n"
        f"* TortureDoc: (torture-doc).  {entry_desc}\n"
        "END-INFO-DIR-ENTRY\n\n"
        "\x1f\nFile: torture-doc.info,  Node: Top,  Up: (dir)\n\n"
        f"TortureDoc manual: {entry_desc}\n"
    ).encode()
    return gzip.compress(body, mtime=1_700_000_000)


def _parse_kv_env(path: Path) -> dict[str, str]:
    out = {}
    if not path.is_file():
        return out
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def _chmod_writable_tree(root: Path):
    if not root.exists():
        return
    for dp, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            p = Path(dp) / name
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o755 if p.is_dir() else 0o644)
                except OSError:
                    pass


def run_merge_deep_suite(
    mortis_bin: Path,
    workdir: Path,
    profile_target: Path,
    extra_profile_repos: str,
    helpers: dict,
) -> list[str]:
    print("=== Tier 3c: Deep mortis-merge Parity (T6-T11: protect, collision, RO/FIFO/GNU-tar, split-usr, finalize, mask/env, EAPI) ===")
    is_root = os.geteuid() == 0
    nonroot_env = portage_nonroot_env()
    base = workdir / "merge_deep"
    _chmod_writable_tree(base)
    shutil.rmtree(base, ignore_errors=True)
    pkgdir, tmpdir, overlay = base / "pkgdir", base / "tmp", base / "overlay"
    for d in (pkgdir, tmpdir, base / "distfiles"):
        d.mkdir(parents=True, exist_ok=True)
    _setup_deep_overlay(overlay)

    repos_txt = (
        f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
        f"[deep-ov]\nlocation = {overlay}\npriority = 60\n{extra_profile_repos}"
    )

    # --- Build GPKGs for T6-T10 ---
    entries = []
    # T6: CONFIG_PROTECT / CONFIG_PROTECT_MASK / ConfMem / mode-only / file->sym
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-prot-1.0", "0",
            [
                ("dir", p, 0o755)
                for p in ("image", "image/etc", "image/etc/unprot", "image/usr", "image/usr/share", "image/usr/share/prot")
            ] + [
                ("file", "image/etc/app.conf", 0o644, b"app=v1\n"),
                ("file", "image/etc/unprot/free.conf", 0o644, b"free=v1\n"),
                ("file", "image/etc/modeonly.conf", 0o644, b"same-content\n"),
                ("file", "image/etc/linkconf", 0o644, b"was-regular-v1\n"),
                ("file", "image/usr/share/prot/data.ini", 0o644, b"ini=v1\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-prot-2.0", "0",
            [
                ("dir", p, 0o755)
                for p in ("image", "image/etc", "image/etc/unprot", "image/usr", "image/usr/share", "image/usr/share/prot")
            ] + [
                ("file", "image/etc/app.conf", 0o644, b"app=v2\n"),
                ("file", "image/etc/unprot/free.conf", 0o644, b"free=v2\n"),
                ("file", "image/etc/modeonly.conf", 0o600, b"same-content\n"),
                ("sym", "image/etc/linkconf", "app.conf"),
                ("file", "image/usr/share/prot/data.ini", 0o644, b"ini=v2\n"),
            ],
        ),
        # v3 ships IDENTICAL protected files to v2 -> must NOT generate ._cfg0001_*
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-prot-3.0", "0",
            [
                ("dir", p, 0o755)
                for p in ("image", "image/etc", "image/etc/unprot", "image/usr", "image/usr/share", "image/usr/share/prot")
            ] + [
                ("file", "image/etc/app.conf", 0o644, b"app=v2\n"),
                ("file", "image/etc/unprot/free.conf", 0o644, b"free=v3\n"),
                ("file", "image/etc/modeonly.conf", 0o600, b"same-content\n"),
                ("sym", "image/etc/linkconf", "app.conf"),
                ("file", "image/usr/share/prot/data.ini", 0o644, b"ini=v2\n"),
            ],
        ),
        # v4 ships NEW app.conf -> must allocate ._cfg0001_app.conf
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-prot-4.0", "0",
            [
                ("dir", p, 0o755)
                for p in ("image", "image/etc", "image/etc/unprot", "image/usr", "image/usr/share", "image/usr/share/prot")
            ] + [
                ("file", "image/etc/app.conf", 0o644, b"app=v4\n"),
                ("file", "image/etc/unprot/free.conf", 0o644, b"free=v4\n"),
                ("file", "image/etc/modeonly.conf", 0o600, b"same-content\n"),
                ("sym", "image/etc/linkconf", "app.conf"),
                ("file", "image/usr/share/prot/data.ini", 0o644, b"ini=v2\n"),
            ],
        ),
    ])

    # T7a: collision-protect vs protect-owned, COLLISION_IGNORE, cross-SLOT collision
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-orphan-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share", "image/usr/share/orphan")]
            + [("file", "image/usr/share/orphan/x.txt", 0o644, b"pkg-owned\n")],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-ignored-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share", "image/usr/share/ignored")]
            + [("file", "image/usr/share/ignored/y.txt", 0o644, b"pkg-ignored-ok\n")],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-cslot-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share")]
            + [("file", "image/usr/share/shared-slot.txt", 0o644, b"slot-0\n")],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-cslot-2.0", "1",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share")]
            + [("file", "image/usr/share/shared-slot.txt", 0o644, b"slot-1\n")],
        ),
    ])

    # T7b: RO dir (0555), RO file (0444), FIFO, GNU longname (>140B) + longlink (>120B), special names, xz_bcj/bz2/gz
    long_dir = "a" * 55 + "/" + "b" * 55
    long_file = f"image/usr/share/deep-spec/{long_dir}/" + "c" * 45 + ".txt"
    long_target = "../" * 4 + "target_" + "x" * 115
    spec_dirs = [
        ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
        ("dir", "image/usr/share/deep-spec", 0o755),
        ("dir", "image/usr/share/deep-spec/ro_dir", 0o555),
        ("dir", f"image/usr/share/deep-spec/{'a' * 55}", 0o755),
        ("dir", f"image/usr/share/deep-spec/{long_dir}", 0o755),
    ]
    entries.extend([
        _build_pkg_custom(
            pkgdir, helpers, "app-misc", "deep-spec-1.0", "0",
            spec_dirs + [
                ("file", "image/usr/share/deep-spec/ro_dir/locked.txt", 0o444, b"ro-v1\n"),
                ("sym", "image/usr/share/deep-spec/ro_dir/locked.link", "locked.txt"),
                ("file", long_file, 0o644, b"gnu-long-v1\n"),
                ("sym", "image/usr/share/deep-spec/long.link", long_target),
                ("file", "image/usr/share/deep-spec/weird'file [1].txt", 0o644, b"weird-v1\n"),
            ],
            codec="xz_bcj",
            tar_format=tarfile.GNU_FORMAT,
        ),
        _build_pkg_custom(
            pkgdir, helpers, "app-misc", "deep-spec-2.0", "0",
            spec_dirs + [
                ("file", "image/usr/share/deep-spec/ro_dir/locked.txt", 0o444, b"ro-v2\n"),
                ("sym", "image/usr/share/deep-spec/ro_dir/locked.link", "locked.txt"),
                ("file", long_file, 0o644, b"gnu-long-v2\n"),
                ("sym", "image/usr/share/deep-spec/long.link", long_target),
                ("file", "image/usr/share/deep-spec/weird'file [1].txt", 0o644, b"weird-v2\n"),
            ],
            codec="bz2",
            tar_format=tarfile.GNU_FORMAT,
        ),
        _build_pkg_custom(
            pkgdir, helpers, "app-misc", "deep-gz-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share")]
            + [("file", "image/usr/share/codec-gz.txt", 0o644, b"gz-payload\n")],
            codec="gz",
        ),
    ])

    # T8: split-usr + ELF DT_RUNPATH=$ORIGIN + /etc/ld.so.conf.d/custom.conf
    slib1_a = helpers["build_minimal_elf64"](True, soname="libtsplit.so.1")
    slib1_b = helpers["build_minimal_elf64"](True, soname="libtcustom.so.1")
    slib1_c = helpers["build_minimal_elf64"](True, soname="libtorig.so.1")
    slib2_a = helpers["build_minimal_elf64"](True, soname="libtsplit.so.2")
    slib2_b = helpers["build_minimal_elf64"](True, soname="libtcustom.so.2")
    slib2_c = helpers["build_minimal_elf64"](True, soname="libtorig.so.2")
    sapp1 = helpers["build_minimal_elf64"](
        False,
        needed=["libtsplit.so.1", "libtcustom.so.1", "libtorig.so.1"],
        runpath="$ORIGIN",
    )
    sapp2 = helpers["build_minimal_elf64"](
        False,
        needed=["libtsplit.so.2", "libtcustom.so.2", "libtorig.so.2"],
        runpath="$ORIGIN",
    )
    split_dirs = [
        ("dir", p, 0o755)
        for p in (
            "image", "image/lib64", "image/opt", "image/opt/custom", "image/opt/custom/lib64",
            "image/usr", "image/usr/lib64", "image/usr/lib64/torig",
        )
    ]
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-splitlib-1.0", "0/1",
            split_dirs + [
                ("file", "image/lib64/libtsplit.so.1.0.0", 0o755, slib1_a),
                ("sym", "image/lib64/libtsplit.so.1", "libtsplit.so.1.0.0"),
                ("file", "image/opt/custom/lib64/libtcustom.so.1.0.0", 0o755, slib1_b),
                ("sym", "image/opt/custom/lib64/libtcustom.so.1", "libtcustom.so.1.0.0"),
                ("file", "image/usr/lib64/torig/libtorig.so.1.0.0", 0o755, slib1_c),
                ("sym", "image/usr/lib64/torig/libtorig.so.1", "libtorig.so.1.0.0"),
            ],
            needed2=(
                "X86_64;/lib64/libtsplit.so.1.0.0;libtsplit.so.1;;;x86_64\n"
                "X86_64;/opt/custom/lib64/libtcustom.so.1.0.0;libtcustom.so.1;;;x86_64\n"
                "X86_64;/usr/lib64/torig/libtorig.so.1.0.0;libtorig.so.1;;;x86_64\n"
            ),
            provides="x86_64: libtsplit.so.1 libtcustom.so.1 libtorig.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-splitlib-2.0", "0/2",
            split_dirs + [
                ("file", "image/lib64/libtsplit.so.2.0.0", 0o755, slib2_a),
                ("sym", "image/lib64/libtsplit.so.2", "libtsplit.so.2.0.0"),
                ("file", "image/opt/custom/lib64/libtcustom.so.2.0.0", 0o755, slib2_b),
                ("sym", "image/opt/custom/lib64/libtcustom.so.2", "libtcustom.so.2.0.0"),
                ("file", "image/usr/lib64/torig/libtorig.so.2.0.0", 0o755, slib2_c),
                ("sym", "image/usr/lib64/torig/libtorig.so.2", "libtorig.so.2.0.0"),
            ],
            needed2=(
                "X86_64;/lib64/libtsplit.so.2.0.0;libtsplit.so.2;;;x86_64\n"
                "X86_64;/opt/custom/lib64/libtcustom.so.2.0.0;libtcustom.so.2;;;x86_64\n"
                "X86_64;/usr/lib64/torig/libtorig.so.2.0.0;libtorig.so.2;;;x86_64\n"
            ),
            provides="x86_64: libtsplit.so.2 libtcustom.so.2 libtorig.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-splitapp-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64", "image/usr/lib64/torig")]
            + [("file", "image/usr/lib64/torig/app", 0o755, sapp1)],
            needed2="X86_64;/usr/lib64/torig/app;;$ORIGIN;libtsplit.so.1,libtcustom.so.1,libtorig.so.1;x86_64\n",
            requires="x86_64: libtsplit.so.1 libtcustom.so.1 libtorig.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-splitapp-2.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64", "image/usr/lib64/torig")]
            + [("file", "image/usr/lib64/torig/app", 0o755, sapp2)],
            needed2="X86_64;/usr/lib64/torig/app;;$ORIGIN;libtsplit.so.2,libtcustom.so.2,libtorig.so.2;x86_64\n",
            requires="x86_64: libtsplit.so.2 libtcustom.so.2 libtorig.so.2\n",
        ),
    ])

    # T9: finalize.rs (/etc/env.d + /usr/share/info/*.info.gz)
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-finalize-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/etc", "image/etc/env.d", "image/usr", "image/usr/share", "image/usr/share/info")]
            + [
                ("file", "image/etc/env.d/99torture-env", 0o644, b'TORTURE_VAR="/opt/torture-v1"\nLDPATH="/opt/torture/lib64"\n'),
                ("file", "image/usr/share/info/torture-doc.info.gz", 0o644, _make_info_gz("v1 manual.")),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-finalize-2.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/etc", "image/etc/env.d", "image/usr", "image/usr/share", "image/usr/share/info")]
            + [
                ("file", "image/etc/env.d/99torture-env", 0o644, b'TORTURE_VAR="/opt/torture-v2"\nLDPATH="/opt/torture/lib64"\n'),
                ("file", "image/usr/share/info/torture-doc.info.gz", 0o644, _make_info_gz("v2 manual.")),
            ],
        ),
    ])

    # T10a: INSTALL_MASK negation + nodoc + noman + noinfo
    entries.append(
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-mask-1.0", "0",
            [
                ("dir", p, 0o755)
                for p in (
                    "image", "image/usr", "image/usr/share", "image/usr/share/doc", "image/usr/share/doc/deep-mask-1.0",
                    "image/usr/share/man", "image/usr/share/man/man1", "image/usr/share/info", "image/usr/share/masked",
                )
            ] + [
                ("file", "image/usr/share/doc/deep-mask-1.0/README", 0o644, b"doc\n"),
                ("file", "image/usr/share/man/man1/deep.1", 0o644, b"man\n"),
                ("file", "image/usr/share/info/deep.info", 0o644, b"info\n"),
                ("file", "image/usr/share/masked/drop.txt", 0o644, b"drop\n"),
                ("file", "image/usr/share/masked/keep.txt", 0o644, b"keep\n"),
                ("file", "image/usr/share/ok.txt", 0o644, b"ok\n"),
            ],
        )
    )

    # T11a: RESTRICT="preserve-libs" (mirrors dev-java/openjdk-bin)
    rpl1 = helpers["build_minimal_elf64"](True, soname="librpl.so.1")
    rpl2 = helpers["build_minimal_elf64"](True, soname="librpl.so.2")
    rpl_app = helpers["build_minimal_elf64"](False, needed="librpl.so.1")
    entries.extend([
        _build_pkg_custom(
            pkgdir, helpers, "dev-libs", "deep-rpl-1.0", "0/1",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64")]
            + [
                ("file", "image/usr/lib64/librpl.so.1.0.0", 0o755, rpl1),
                ("sym", "image/usr/lib64/librpl.so.1", "librpl.so.1.0.0"),
            ],
            restrict="preserve-libs",
            needed2="X86_64;/usr/lib64/librpl.so.1.0.0;librpl.so.1;;;x86_64\n",
            provides="x86_64: librpl.so.1\n",
        ),
        _build_pkg_custom(
            pkgdir, helpers, "dev-libs", "deep-rpl-2.0", "0/2",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64")]
            + [
                ("file", "image/usr/lib64/librpl.so.2.0.0", 0o755, rpl2),
                ("sym", "image/usr/lib64/librpl.so.2", "librpl.so.2.0.0"),
            ],
            restrict="preserve-libs",
            needed2="X86_64;/usr/lib64/librpl.so.2.0.0;librpl.so.2;;;x86_64\n",
            provides="x86_64: librpl.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-rpl-app-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/bin")]
            + [("file", "image/usr/bin/rpl-app", 0o755, rpl_app)],
            needed2="X86_64;/usr/bin/rpl-app;;;librpl.so.1;x86_64\n",
            requires="x86_64: librpl.so.1\n",
        ),
        # T11d: GPKG with RESTRICT=strip for instprep (-binpkg-dostrip -binpkg-docompress)
        _build_pkg_custom(
            pkgdir, helpers, "app-misc", "deep-instprep-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share", "image/usr/share/instprep")]
            + [("file", "image/usr/share/instprep/data.txt", 0o644, b"instprep-ok\n")],
            restrict="strip",
        ),
    ])

    # T17a (M-03): Cross-dir SONAME symlink preserved-libs (`/usr/lib64/libxdir.so.1 -> xdirpkg/libxdir.so.1.0.0`)
    xlib1 = helpers["build_minimal_elf64"](True, soname="libxdir.so.1")
    xlib2 = helpers["build_minimal_elf64"](True, soname="libxdir.so.2")
    xapp1 = helpers["build_minimal_elf64"](False, needed="libxdir.so.1")
    xapp2 = helpers["build_minimal_elf64"](False, needed="libxdir.so.2")
    xdir_dirs = [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64", "image/usr/lib64/xdirpkg")]
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-xdir-1.0", "0/1",
            xdir_dirs + [
                ("file", "image/usr/lib64/xdirpkg/libxdir.so.1.0.0", 0o755, xlib1),
                ("sym", "image/usr/lib64/libxdir.so.1", "xdirpkg/libxdir.so.1.0.0"),
            ],
            needed2="X86_64;/usr/lib64/xdirpkg/libxdir.so.1.0.0;libxdir.so.1;;;x86_64\n",
            provides="x86_64: libxdir.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-xdir-2.0", "0/2",
            xdir_dirs + [
                ("file", "image/usr/lib64/xdirpkg/libxdir.so.2.0.0", 0o755, xlib2),
                ("sym", "image/usr/lib64/libxdir.so.2", "xdirpkg/libxdir.so.2.0.0"),
            ],
            needed2="X86_64;/usr/lib64/xdirpkg/libxdir.so.2.0.0;libxdir.so.2;;;x86_64\n",
            provides="x86_64: libxdir.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-xdir-app-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/bin")]
            + [("file", "image/usr/bin/xdir-app", 0o755, xapp1)],
            needed2="X86_64;/usr/bin/xdir-app;;;libxdir.so.1;x86_64\n",
            requires="x86_64: libxdir.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-xdir-app-2.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/bin")]
            + [("file", "image/usr/bin/xdir-app", 0o755, xapp2)],
            needed2="X86_64;/usr/bin/xdir-app;;;libxdir.so.2;x86_64\n",
            requires="x86_64: libxdir.so.2\n",
        ),
    ])

    # T17b (M-04): INSTALL_MASK stripping a .so already present in binpkg NEEDED.ELF.2
    m04_lib1 = helpers["build_minimal_elf64"](True, soname="libm04.so.1")
    m04_lib2 = helpers["build_minimal_elf64"](True, soname="libm04.so.2")
    m04_app = helpers["build_minimal_elf64"](False, needed="libm04.so.1")
    m04_dirs = [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/lib64")]
    entries.extend([
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-m04-1.0", "0/1",
            m04_dirs + [
                ("file", "image/usr/lib64/libm04.so.1.0.0", 0o755, m04_lib1),
                ("sym", "image/usr/lib64/libm04.so.1", "libm04.so.1.0.0"),
            ],
            needed2="X86_64;/usr/lib64/libm04.so.1.0.0;libm04.so.1;;;x86_64\n",
            provides="x86_64: libm04.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "dev-libs", "deep-m04-2.0", "0/2",
            m04_dirs + [
                ("file", "image/usr/lib64/libm04.so.1.0.0", 0o755, m04_lib1),
                ("sym", "image/usr/lib64/libm04.so.1", "libm04.so.1.0.0"),
                ("file", "image/usr/lib64/libm04.so.2.0.0", 0o755, m04_lib2),
                ("sym", "image/usr/lib64/libm04.so.2", "libm04.so.2.0.0"),
            ],
            needed2=(
                "X86_64;/usr/lib64/libm04.so.1.0.0;libm04.so.1;;;x86_64\n"
                "X86_64;/usr/lib64/libm04.so.2.0.0;libm04.so.2;;;x86_64\n"
            ),
            provides="x86_64: libm04.so.1 libm04.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "deep-m04-app-1.0", "0",
            [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/bin")]
            + [("file", "image/usr/bin/m04-app", 0o755, m04_app)],
            needed2="X86_64;/usr/bin/m04-app;;;libm04.so.1;x86_64\n",
            requires="x86_64: libm04.so.1\n",
        ),
    ])

    # T17d-bin (M-09): GPKG carrying stale binhost `metadata/INSTALL_MASK`
    m09_rel = Path("app-misc/deep-m09-stale/deep-m09-stale-1.0-1.gpkg.tar")
    m09_dest = pkgdir / m09_rel
    m09_img = [
        ("dir", p, 0o755)
        for p in ("image", "image/usr", "image/usr/share", "image/usr/share/m09-local", "image/usr/share/m09-keep")
    ] + [
        ("file", "image/usr/share/m09-local/drop.txt", 0o644, b"drop\n"),
        ("file", "image/usr/share/m09-keep/stale-ok.txt", 0o644, b"keep\n"),
    ]
    m09_env_bz2 = helpers["xform_bytes"](b'declare -x EAPI="8"\n', ["bzip2", "-1", "-c"])
    m09_meta = [
        ("file", f"metadata/{k}", 0o644, f"{v}\n".encode())
        for k, v in (
            ("CATEGORY", "app-misc"), ("PF", "deep-m09-stale-1.0"), ("SLOT", "0"), ("EAPI", "8"),
            ("KEYWORDS", "amd64"), ("LICENSE", "MIT"), ("DEFINED_PHASES", "-"),
            ("BUILD_ID", "1"), ("BUILD_TIME", "1700000000"), ("CHOST", "x86_64-pc-linux-gnu"),
            ("SIZE", "10"), ("repository", "gentoo"), ("INSTALL_MASK", "/usr/share/stale-binhost/*"),
        )
    ] + [
        ("file", "metadata/NEEDED.ELF.2", 0o644, b""),
        ("file", "metadata/PROVIDES", 0o644, b""),
        ("file", "metadata/REQUIRES", 0o644, b""),
        ("file", "metadata/environment.bz2", 0o644, m09_env_bz2),
        ("file", "metadata/deep-m09-stale-1.0.ebuild", 0o644, b'EAPI=8\nSLOT="0"\nKEYWORDS="amd64"\n'),
    ]
    helpers["build_gpkg"](
        m09_dest, "deep-m09-stale-1.0-1", helpers["make_tar_bytes"](m09_meta), helpers["make_tar_bytes"](m09_img), "zst"
    )
    entries.append((
        {"CPV": "app-misc/deep-m09-stale-1.0", "EAPI": "8", "SLOT": "0", "BUILD_ID": "1", "DEFINED_PHASES": "-"},
        m09_rel, m09_dest,
    ))

    # T17e-bin (#43 / E3-01): EAPI 8 binpkg with full lifecycle hooks (merged under LC_ALL=C.UTF-8)
    for ver in ("1.0", "2.0"):
        eb_body = (
            f'EAPI=8\nSLOT="0"\nKEYWORDS="amd64"\n'
            'pkg_pretend() { :; }\n'
            'pkg_setup() { :; }\n'
            'pkg_preinst() { :; }\n'
            f'pkg_postinst() {{ echo "bin-postinst-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
            f'pkg_prerm() {{ echo "bin-prerm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
            f'pkg_postrm() {{ echo "bin-postrm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
        )
        entries.append(
            _build_pkg(
                pkgdir, helpers, "app-misc", f"deep-lcall-bin-{ver}", "0",
                [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share", "image/usr/share/deep-lcall-bin")]
                + [("file", "image/usr/share/deep-lcall-bin/ver.txt", 0o644, f"v{ver}\n".encode())],
                defined_phases="pretend setup preinst postinst prerm postrm",
                ebuild_body=eb_body,
                env_extra=(
                    'pkg_pretend() { :; }\n'
                    'pkg_setup() { :; }\n'
                    'pkg_preinst() { :; }\n'
                    f'pkg_postinst() {{ echo "bin-postinst-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
                    f'pkg_prerm() {{ echo "bin-prerm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
                    f'pkg_postrm() {{ echo "bin-postrm-{ver}" >> "${{EROOT}}/usr/share/deep-lcall-bin/hooks.log" || die; }}\n'
                ),
                repo="deep-ov",
            )
        )

    helpers["write_packages_index"](pkgdir, entries)
    pkg_idx_snap = (pkgdir / "Packages").read_text()

    failures: list[str] = []

    def run_op(
        root: Path,
        cfg_dir: Path,
        side: str,
        op: str,
        atoms: list[str],
        *,
        use_binpkg: bool = True,
        check: bool = True,
        extra_env: dict | None = None,
    ):
        (pkgdir / "Packages").write_text(pkg_idx_snap)
        env = {
            **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg_dir), "ROOT": str(root),
            "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
            **(extra_env or {}),
        }
        if op == "merge":
            if side == "ref" and is_root:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-1", "--nodeps"]
            else:
                backend = "portage" if side == "ref" else "native"
                cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-1"]
            if use_binpkg:
                cmd.extend(["-K", "--binpkg-respect-use=n"])
        elif op == "unmerge":
            if side == "ref" and is_root:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-c"]
            else:
                backend = "portage" if side == "ref" else "native"
                cmd = [str(mortis_bin), "prune", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-c"]
        else:
            raise ValueError(op)
        return run_cmd([*cmd, *atoms], env=env, check=check)

    def check_diff(label: str, r_ref: Path, r_nat: Path, *, ignore_vdb_keys: tuple[str, ...] = ()):
        diffs = helpers["diff_roots"](r_ref, r_nat, check_ownership=is_root, ignore_vdb_keys=ignore_vdb_keys)
        if diffs:
            failures.extend(f"[{label}] {d}" for d in diffs[:20])
            print(f"  [DIFF] {label}: {len(diffs)} diff(s)")
            for d in diffs[:10]:
                print(f"         {d}")
        else:
            print(f"  [OK] {label}: 0 diffs")

    # =========================================================================
    # T6a: CONFIG_PROTECT + CONFIG_PROTECT_MASK + ConfMem dedup + mode-only + file->sym
    # =========================================================================
    t6_ref, t6_nat, t6_cfg = base / "t6_ref", base / "t6_nat", base / "t6_cfg"
    helpers["init_merged_usr_root"](t6_ref)
    helpers["init_merged_usr_root"](t6_nat)
    _write_cfg(
        t6_cfg, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_conf='CONFIG_PROTECT="/etc /usr/share/prot"\nCONFIG_PROTECT_MASK="/etc/unprot"\n',
    )
    for side, r in (("ref", t6_ref), ("nat", t6_nat)):
        run_op(r, t6_cfg, side, "merge", ["=app-misc/deep-prot-1.0"])
    for r in (t6_ref, t6_nat):
        (r / "etc/app.conf").write_text("app=user-edit\n")
        (r / "etc/unprot/free.conf").write_text("free=user-edit\n")
        (r / "etc/linkconf").write_text("linkconf=user-edit\n")
        (r / "usr/share/prot/data.ini").write_text("ini=user-edit\n")
    for side, r in (("ref", t6_ref), ("nat", t6_nat)):
        run_op(r, t6_cfg, side, "merge", ["=app-misc/deep-prot-2.0"])
    check_diff("T6a-v2-protect-mask-modeonly-sym", t6_ref, t6_nat)
    for side, r in (("ref", t6_ref), ("nat", t6_nat)):
        run_op(r, t6_cfg, side, "merge", ["=app-misc/deep-prot-3.0"])
    check_diff("T6a-v3-confmem-dedup", t6_ref, t6_nat)
    if (t6_nat / "etc/._cfg0001_app.conf").exists():
        failures.append("[T6a-v3] duplicate ._cfg0001_app.conf generated for identical v3 content")
    for side, r in (("ref", t6_ref), ("nat", t6_nat)):
        run_op(r, t6_cfg, side, "merge", ["=app-misc/deep-prot-4.0"])
    check_diff("T6a-v4-next-cfg-slot", t6_ref, t6_nat)
    if not (t6_nat / "etc/._cfg0001_app.conf").is_file():
        failures.append("[T6a-v4] expected ._cfg0001_app.conf for new v4 content")

    # T6b: CONFIG_PROTECT="-*"
    t6b_ref, t6b_nat, t6b_cfg = base / "t6b_ref", base / "t6b_nat", base / "t6b_cfg"
    helpers["init_merged_usr_root"](t6b_ref)
    helpers["init_merged_usr_root"](t6b_nat)
    _write_cfg(t6b_cfg, profile_target, repos_txt, base, pkgdir, tmpdir, extra_conf='CONFIG_PROTECT="-*"\n')
    for side, r in (("ref", t6b_ref), ("nat", t6b_nat)):
        run_op(r, t6b_cfg, side, "merge", ["=app-misc/deep-prot-1.0"])
    for r in (t6b_ref, t6b_nat):
        (r / "etc/app.conf").write_text("app=user-edit\n")
    for side, r in (("ref", t6b_ref), ("nat", t6b_nat)):
        run_op(r, t6b_cfg, side, "merge", ["=app-misc/deep-prot-2.0"])
    check_diff("T6b-config-protect-star-disabled", t6b_ref, t6b_nat)

    # =========================================================================
    # T7a: collision-protect vs protect-owned + COLLISION_IGNORE + cross-SLOT collision
    # =========================================================================
    t7_ref, t7_nat = base / "t7_ref", base / "t7_nat"
    t7_cfg_cp, t7_cfg_po = base / "t7_cfg_cp", base / "t7_cfg_po"
    helpers["init_merged_usr_root"](t7_ref)
    helpers["init_merged_usr_root"](t7_nat)
    _write_cfg(
        t7_cfg_cp, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_feats="collision-protect -protect-owned",
        extra_conf='COLLISION_IGNORE="/usr/share/ignored"\n',
    )
    _write_cfg(
        t7_cfg_po, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_feats="protect-owned -collision-protect",
    )
    for r in (t7_ref, t7_nat):
        (r / "usr/share/orphan").mkdir(parents=True, exist_ok=True)
        (r / "usr/share/ignored").mkdir(parents=True, exist_ok=True)
        (r / "usr/share/orphan/x.txt").write_text("unowned-orphan\n")
        (r / "usr/share/ignored/y.txt").write_text("unowned-ignored\n")

    rc_cp_ref = run_op(t7_ref, t7_cfg_cp, "ref", "merge", ["=app-misc/deep-orphan-1.0"], check=False).returncode
    rc_cp_nat = run_op(t7_nat, t7_cfg_cp, "nat", "merge", ["=app-misc/deep-orphan-1.0"], check=False).returncode
    if rc_cp_ref == 0 or rc_cp_nat == 0:
        failures.append(f"[T7a-collision-protect] expected both to reject unowned file: ref={rc_cp_ref} nat={rc_cp_nat}")
    else:
        print("  [OK] T7a-collision-protect-rejects-unowned")

    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_cp, side, "merge", ["=app-misc/deep-ignored-1.0"])
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-orphan-1.0"])
    check_diff("T7a-collision-ignore-and-protect-owned-unowned", t7_ref, t7_nat)

    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-cslot-1.0"])
    rc_cs_ref = run_op(t7_ref, t7_cfg_po, "ref", "merge", ["=app-misc/deep-cslot-2.0"], check=False).returncode
    rc_cs_nat = run_op(t7_nat, t7_cfg_po, "nat", "merge", ["=app-misc/deep-cslot-2.0"], check=False).returncode
    if rc_cs_ref == 0 or rc_cs_nat == 0:
        failures.append(f"[T7a-cross-slot] expected both to reject cross-SLOT collision: ref={rc_cs_ref} nat={rc_cs_nat}")
    else:
        print("  [OK] T7a-cross-slot-collision-rejected")

    # =========================================================================
    # T7b: RO dir (0555), RO file (0444), FIFO, GNU longname/longlink, special names, xz_bcj/bz2/gz
    # =========================================================================
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-spec-1.0", "=app-misc/deep-gz-1.0"])
    check_diff("T7b-v1-rodir-fifo-gnulong-xzbcj-gz", t7_ref, t7_nat)
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-spec-2.0"])
    check_diff("T7b-v2-upgrade-rodir-fifo-bz2", t7_ref, t7_nat)
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "unmerge", ["=app-misc/deep-spec-2.0"])
    check_diff("T7b-unmerge-rodir-gnulong", t7_ref, t7_nat)

    # T7c: named FIFO install -> mode-upgrade (0640 -> 0600) -> unmerge via source ebuild
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-fifo-1.0"], use_binpkg=False)
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "merge", ["=app-misc/deep-fifo-2.0"], use_binpkg=False)
    check_diff("T7c-fifo-upgrade-0640-to-0600", t7_ref, t7_nat)
    for side, r in (("ref", t7_ref), ("nat", t7_nat)):
        run_op(r, t7_cfg_po, side, "unmerge", ["=app-misc/deep-fifo-2.0"])
    check_diff("T7c-fifo-unmerge", t7_ref, t7_nat)

    # =========================================================================
    # T8: split-usr + ELF DT_RUNPATH=$ORIGIN + /etc/ld.so.conf.d/*.conf + preserved-libs
    # =========================================================================
    t8_ref, t8_nat, t8_cfg = base / "t8_ref", base / "t8_nat", base / "t8_cfg"
    init_split_usr_root(t8_ref)
    init_split_usr_root(t8_nat)
    _write_cfg(t8_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    for side, r in (("ref", t8_ref), ("nat", t8_nat)):
        run_op(r, t8_cfg, side, "merge", ["=dev-libs/deep-splitlib-1.0", "=app-misc/deep-splitapp-1.0"])
    for side, r in (("ref", t8_ref), ("nat", t8_nat)):
        run_op(r, t8_cfg, side, "merge", ["=dev-libs/deep-splitlib-2.0"])
    check_diff("T8a-split-usr-runpath-ldconfd-preserved", t8_ref, t8_nat)
    for lib_rel in ("lib64/libtsplit.so.1.0.0", "opt/custom/lib64/libtcustom.so.1.0.0", "usr/lib64/torig/libtorig.so.1.0.0"):
        if not (t8_nat / lib_rel).is_file():
            failures.append(f"[T8a] expected preserved lib missing in split-usr native root: {lib_rel}")
    for side, r in (("ref", t8_ref), ("nat", t8_nat)):
        run_op(r, t8_cfg, side, "merge", ["=app-misc/deep-splitapp-2.0"])
    check_diff("T8b-split-usr-preserved-reclaimed", t8_ref, t8_nat)

    # =========================================================================
    # T9: finalize.rs (/etc/env.d -> /etc/profile.env & /etc/ld.so.conf, /usr/share/info/dir)
    # =========================================================================
    t9_ref, t9_nat, t9_cfg = base / "t9_ref", base / "t9_nat", base / "t9_cfg"
    helpers["init_merged_usr_root"](t9_ref)
    helpers["init_merged_usr_root"](t9_nat)
    _write_cfg(t9_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    has_install_info = shutil.which("install-info") is not None

    def check_finalize(label: str, expect_var: str | None, expect_ld: bool, expect_info: str | None):
        check_diff(label, t9_ref, t9_nat)
        for tag, r in (("ref", t9_ref), ("nat", t9_nat)):
            env_kv = _parse_kv_env(r / "etc/profile.env")
            got_v = env_kv.get("TORTURE_VAR")
            if got_v != expect_var:
                failures.append(f"[{label}] {tag} /etc/profile.env TORTURE_VAR={got_v!r}, expected {expect_var!r}")
            ld_lines = {ln.strip() for ln in (r / "etc/ld.so.conf").read_text().splitlines() if ln.strip()}
            if ("/opt/torture/lib64" in ld_lines) != expect_ld:
                failures.append(f"[{label}] {tag} /etc/ld.so.conf /opt/torture/lib64 present={'yes' if '/opt/torture/lib64' in ld_lines else 'no'}, expected {expect_ld}")
            if has_install_info:
                info_dir = r / "usr/share/info/dir"
                info_txt = info_dir.read_text(errors="replace") if info_dir.is_file() else ""
                if expect_info is not None:
                    if expect_info not in info_txt:
                        failures.append(f"[{label}] {tag} /usr/share/info/dir missing {expect_info!r}")
                elif "TortureDoc" in info_txt:
                    failures.append(f"[{label}] {tag} /usr/share/info/dir still mentions TortureDoc after unmerge")

    for side, r in (("ref", t9_ref), ("nat", t9_nat)):
        run_op(r, t9_cfg, side, "merge", ["=app-misc/deep-finalize-1.0"])
    check_finalize("T9a-finalize-v1-env-ld-info", "/opt/torture-v1", True, "v1 manual.")
    # Clear Portage's cached integer-second `info` mtime in mtimedb so Portage's
    # 1-second ST_MTIME check reliably triggers install-info even when v1 and v2
    # merge within the same wall-clock second.
    for r in (t9_ref, t9_nat):
        mt = r / "var/cache/edb/mtimedb"
        if mt.is_file():
            import json as _json
            data = _json.loads(mt.read_text())
            data.pop("info", None)
            mt.write_text(_json.dumps(data))
    for side, r in (("ref", t9_ref), ("nat", t9_nat)):
        run_op(r, t9_cfg, side, "merge", ["=app-misc/deep-finalize-2.0"])
    check_finalize("T9b-finalize-v2-env-ld-info", "/opt/torture-v2", True, "v2 manual.")
    for side, r in (("ref", t9_ref), ("nat", t9_nat)):
        run_op(r, t9_cfg, side, "unmerge", ["=app-misc/deep-finalize-2.0"])
    check_finalize("T9c-finalize-unmerge-cleanup", None, False, None)

    # =========================================================================
    # T10: INSTALL_MASK negation + nodoc/noman/noinfo, PKG_INSTALL_MASK, package.env hooks
    # =========================================================================
    t10_ref, t10_nat, t10_cfg = base / "t10_ref", base / "t10_nat", base / "t10_cfg"
    helpers["init_merged_usr_root"](t10_ref)
    helpers["init_merged_usr_root"](t10_nat)
    _write_cfg(
        t10_cfg, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_feats="nodoc noman noinfo",
        extra_conf='INSTALL_MASK="/usr/share/masked/* -/usr/share/masked/keep.txt"\n',
    )
    for side, r in (("ref", t10_ref), ("nat", t10_nat)):
        run_op(r, t10_cfg, side, "merge", ["=app-misc/deep-mask-1.0"])
    check_diff("T10a-install-mask-negation-nodoc-noman-noinfo", t10_ref, t10_nat)
    if not (t10_nat / "usr/share/masked/keep.txt").is_file() or (t10_nat / "usr/share/masked/drop.txt").exists():
        failures.append("[T10a] INSTALL_MASK negation mismatch on /usr/share/masked/{keep,drop}.txt")

    # T10b: PKG_INSTALL_MASK during source buildpkg
    pim_ref, pim_nat = base / "pim_ref", base / "pim_nat"
    pim_pkg_ref, pim_pkg_nat = base / "pim_pkg_ref", base / "pim_pkg_nat"
    pim_cfg_ref, pim_cfg_nat = base / "pim_cfg_ref", base / "pim_cfg_nat"
    for r in (pim_ref, pim_nat):
        helpers["init_merged_usr_root"](r)
    for pd, cd in ((pim_pkg_ref, pim_cfg_ref), (pim_pkg_nat, pim_cfg_nat)):
        pd.mkdir(parents=True, exist_ok=True)
        _write_cfg(
            cd, profile_target, repos_txt, base, pd, tmpdir,
            extra_feats="buildpkg",
            extra_conf='PKG_INSTALL_MASK="/usr/share/stripped/*"\n',
        )
    run_op(pim_ref, pim_cfg_ref, "ref", "merge", ["=app-misc/deep-pim-1.0"], use_binpkg=False)
    run_op(pim_nat, pim_cfg_nat, "nat", "merge", ["=app-misc/deep-pim-1.0"], use_binpkg=False)
    # Each side builds its own GPKG with independent timestamps/compression headers, so BINPKGMD5 differs.
    check_diff("T10b-pkg-install-mask-buildpkg-root", pim_ref, pim_nat, ignore_vdb_keys=("BINPKGMD5",))
    for tag, pd in (("ref", pim_pkg_ref), ("nat", pim_pkg_nat)):
        gpkgs = list(pd.glob("app-misc/deep-pim/deep-pim-1.0-*.gpkg.tar"))
        if not gpkgs:
            failures.append(f"[T10b] {tag} did not produce deep-pim-1.0 GPKG")
            continue
        with tarfile.open(gpkgs[0], "r") as outer:
            img_mem = next((m for m in outer.getmembers() if "/image.tar" in m.name), None)
            if img_mem is None:
                failures.append(f"[T10b] {tag} GPKG missing image.tar")
                continue
            raw = outer.extractfile(img_mem).read()
            dec = {".zst": ["zstd", "-d", "-q", "-c"], ".xz": ["xz", "-d", "-c"], ".bz2": ["bzip2", "-d", "-c"], ".gz": ["gzip", "-d", "-c"]}
            ext = img_mem.name[img_mem.name.rfind(".") :]
            tar_bytes = helpers["xform_bytes"](raw, dec[ext]) if ext in dec else raw
            with tarfile.open(fileobj=__import__("io").BytesIO(tar_bytes), mode="r:*") as itf:
                names = [m.name for m in itf.getmembers()]
            if any("junk.txt" in n for n in names):
                failures.append(f"[T10b] {tag} GPKG still contains PKG_INSTALL_MASK file junk.txt")
            if not any("ok.txt" in n for n in names):
                failures.append(f"[T10b] {tag} GPKG missing kept file ok.txt")

    # T10c: /etc/portage/package.env (KEY=VAL override) + /etc/portage/env/<cat>/<pkg> (per-package user bashrc hooks)
    penv_ref, penv_nat, penv_cfg = base / "penv_ref", base / "penv_nat", base / "penv_cfg"
    helpers["init_merged_usr_root"](penv_ref)
    helpers["init_merged_usr_root"](penv_nat)
    _write_cfg(penv_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    (penv_cfg / "etc/portage/env/app-misc").mkdir(parents=True, exist_ok=True)
    (penv_cfg / "etc/portage/env/torture-vars.conf").write_text('INSTALL_MASK="/usr/share/env-masked/*"\n')
    (penv_cfg / "etc/portage/package.env").write_text("app-misc/deep-penv torture-vars.conf\n")
    (penv_cfg / "etc/portage/env/app-misc/deep-penv").write_text(
        'post_pkg_preinst() {\n'
        '\techo "injected-by-pkg-bashrc" > "${ED}/usr/share/deep-penv/env-injected.txt" || die\n'
        '}\n'
        'post_pkg_postinst() {\n'
        '\techo "postinst-ran" > "${EROOT}/usr/share/deep-penv/postinst-marker.txt" || die\n'
        '}\n'
    )
    for side, r in (("ref", penv_ref), ("nat", penv_nat)):
        run_op(r, penv_cfg, side, "merge", ["=app-misc/deep-penv-1.0"], use_binpkg=False)
    check_diff("T10c-package-env-and-per-pkg-bashrc", penv_ref, penv_nat)
    if (penv_nat / "usr/share/env-masked/drop.txt").exists():
        failures.append("[T10c] package.env INSTALL_MASK did not mask /usr/share/env-masked/drop.txt")
    for rel_m, want in (
        ("usr/share/deep-penv/env-injected.txt", "injected-by-pkg-bashrc\n"),
        ("usr/share/deep-penv/postinst-marker.txt", "postinst-ran\n"),
    ):
        p = penv_nat / rel_m
        if not p.is_file() or p.read_text() != want:
            failures.append(f"[T10c] native missing expected hook output {rel_m}")

    # =========================================================================
    # T11: EAPI merge semantics (RESTRICT=preserve-libs, EAPI 8 vs 9 D-symlink, IDEPEND order, instprep)
    # =========================================================================
    t11_ref, t11_nat, t11_cfg = base / "t11_ref", base / "t11_nat", base / "t11_cfg"
    helpers["init_merged_usr_root"](t11_ref)
    helpers["init_merged_usr_root"](t11_nat)
    _write_cfg(t11_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)

    # T11a: RESTRICT="preserve-libs" disables preservation on upgrade
    for side, r in (("ref", t11_ref), ("nat", t11_nat)):
        run_op(r, t11_cfg, side, "merge", ["=dev-libs/deep-rpl-1.0", "=app-misc/deep-rpl-app-1.0"])
    for side, r in (("ref", t11_ref), ("nat", t11_nat)):
        run_op(r, t11_cfg, side, "merge", ["=dev-libs/deep-rpl-2.0"])
    check_diff("T11a-restrict-preserve-libs", t11_ref, t11_nat)
    if (t11_nat / "usr/lib64/librpl.so.1.0.0").exists():
        failures.append("[T11a] RESTRICT=preserve-libs still preserved librpl.so.1.0.0 in native root")

    # T11b: EAPI 8 strips `${D}` from absolute symlinks; EAPI 9 keeps verbatim.
    # Run in isolated roots so T11d stays independent.
    t11b_ref, t11b_nat = base / "t11b_ref", base / "t11b_nat"
    helpers["init_merged_usr_root"](t11b_ref)
    helpers["init_merged_usr_root"](t11b_nat)
    for side, r in (("ref", t11b_ref), ("nat", t11b_nat)):
        run_op(r, t11_cfg, side, "merge", ["=app-misc/deep-sym-eapi9-1.0"], use_binpkg=False)
    check_diff("T11b-eapi9-d-symlink-verbatim", t11b_ref, t11b_nat)
    if os.readlink(t11b_nat / "usr/share/sym9/abs.link") == "/usr/share/sym9/real.txt":
        failures.append("[T11b] EAPI 9 unexpectedly stripped ${D} from symlink target")

    for side, r in (("ref", t11b_ref), ("nat", t11b_nat)):
        run_op(r, t11_cfg, side, "merge", ["=app-misc/deep-sym-eapi8-1.0"], use_binpkg=False)
    # Note: Portage 3.0.83 `vartree.py:5630` strips `${D}` in `CONTENTS`, while `movefile.py:228-231`
    # computes the stripped `target` then calls same-FS `os.rename(src, dest)` before recreating the
    # symlink (only writing the stripped on-disk link on cross-FS `EXDEV`). Verify full VDB/CONTENTS
    # parity (both sides record `-> /usr/share/sym8/real.txt`) and that mortis also fixes the on-disk link.
    all_diffs_11b = [
        d for d in helpers["diff_roots"](t11b_ref, t11b_nat, is_root)
        if not d.startswith("fs mismatch usr/share/sym8/abs.link:")
    ]
    if all_diffs_11b:
        print(f"  [DIFF] T11b-eapi8-d-symlink-rewrite: {len(all_diffs_11b)} diff(s)")
        for d in all_diffs_11b[:10]:
            print(f"         {d}")
            failures.append(f"[T11b-eapi8-d-symlink-rewrite] {d}")
    elif os.readlink(t11b_nat / "usr/share/sym8/abs.link") != "/usr/share/sym8/real.txt":
        msg = f"[T11b] EAPI 8 did not strip ${{D}}: got {os.readlink(t11b_nat / 'usr/share/sym8/abs.link')!r}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    elif "-> /usr/share/sym8/real.txt" not in (t11b_ref / "var/db/pkg/app-misc/deep-sym-eapi8-1.0/CONTENTS").read_text():
        failures.append("[T11b] expected Portage ref CONTENTS to record stripped /usr/share/sym8/real.txt")
    else:
        print("  [OK] T11b-eapi8-d-symlink-rewrite: 0 VDB/CONTENTS diffs + stripped on-disk symlink")

    # T11c: EAPI 8 IDEPEND merge ordering (isolated single-root Prefix via
    # PORTAGE_OVERRIDE_EPREFIX so BROOT == EROOT and itool merges before iconsumer postinst).
    t11c_root = base / "t11c_root"
    helpers["init_merged_usr_root"](t11c_root)
    _write_cfg(t11c_root, profile_target, repos_txt, base, pkgdir, tmpdir)
    t11c_gdir = t11c_root / "usr/share/portage/config"
    t11c_gdir.mkdir(parents=True, exist_ok=True)
    if not (t11c_gdir / "make.globals").exists():
        os.symlink("/usr/share/portage/config/make.globals", t11c_gdir / "make.globals")
    env_11c = {
        k: v for k, v in os.environ.items()
        if k not in ("ROOT", "PORTAGE_CONFIGROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX")
    }
    env_11c.update({
        **nonroot_env, "PORTAGE_OVERRIDE_EPREFIX": str(t11c_root),
        "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
    })
    run_cmd(
        [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts", "-1", "app-misc/deep-iconsumer"],
        env=env_11c, check=True,
    )
    chk_11c = t11c_root / "usr/share/deep-iconsumer/idepend-checked.txt"
    if not chk_11c.is_file() or chk_11c.read_text() != "verified-idepend\n":
        failures.append("[T11c] EAPI 8 IDEPEND tool was not merged before consumer pkg_postinst")
    else:
        print("  [OK] T11c-eapi8-idepend-merge-order: dep merged before consumer pkg_postinst")

    # T11d: instprep path (`-binpkg-dostrip -binpkg-docompress`) with RESTRICT=strip
    t11d_cfg = base / "t11d_cfg"
    _write_cfg(t11d_cfg, profile_target, repos_txt, base, pkgdir, tmpdir, extra_feats="-binpkg-dostrip -binpkg-docompress")
    for side, r in (("ref", t11_ref), ("nat", t11_nat)):
        run_op(r, t11d_cfg, side, "merge", ["=app-misc/deep-instprep-1.0"])
    check_diff("T11d-instprep-restrict-strip", t11_ref, t11_nat)

    # =========================================================================
    # T17: Wave 1-3 Merge Differential Regressions (M-03, M-04, M-06, M-09, #43/E3-01)
    # =========================================================================
    # T17a (M-03): Cross-dir SONAME symlink preserved-libs (`/usr/lib64/libxdir.so.1 -> xdirpkg/libxdir.so.1.0.0`)
    # Note: Portage 3.0.83 `LinkageMapELF.findConsumers` documents its own limitation when the SONAME
    # symlink is in `ld.so.conf` (`/usr/lib64`) while the target ELF lives outside it (`/usr/lib64/xdirpkg`):
    # Portage sees `hardlinks == set()` in `_find_libs_to_preserve` and drops the lib, breaking `xdir-app`,
    # whereas `mortis-merge` (M-03) preserves both the target ELF and SONAME symlink, then reclaims both cleanly.
    t17a_ref, t17a_nat, t17a_cfg = base / "t17a_ref", base / "t17a_nat", base / "t17a_cfg"
    helpers["init_merged_usr_root"](t17a_ref)
    helpers["init_merged_usr_root"](t17a_nat)
    _write_cfg(t17a_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    for side, r in (("ref", t17a_ref), ("nat", t17a_nat)):
        run_op(r, t17a_cfg, side, "merge", ["=dev-libs/deep-xdir-1.0", "=app-misc/deep-xdir-app-1.0"])
        run_op(r, t17a_cfg, side, "merge", ["=dev-libs/deep-xdir-2.0"])
    if not (t17a_nat / "usr/lib64/xdirpkg/libxdir.so.1.0.0").is_file() or not (t17a_nat / "usr/lib64/libxdir.so.1").is_symlink():
        failures.append("[T17a-m03] cross-dir SONAME symlink or target lib missing in native root")
    else:
        reg_17a = __import__("json").loads((t17a_nat / "var/lib/portage/preserved_libs_registry").read_text())
        if sorted(reg_17a.get("dev-libs/deep-xdir:0", [None, None, []])[2]) != [
            "/usr/lib64/libxdir.so.1", "/usr/lib64/xdirpkg/libxdir.so.1.0.0"
        ]:
            failures.append(f"[T17a-m03] unexpected native preserved_libs_registry: {reg_17a!r}")
        else:
            print("  [OK] T17a-m03-cross-dir-soname-preserved: native preserved both target ELF and cross-dir SONAME symlink")
    for side, r in (("ref", t17a_ref), ("nat", t17a_nat)):
        run_op(r, t17a_cfg, side, "merge", ["=app-misc/deep-xdir-app-2.0"])
    check_diff("T17a-m03-cross-dir-soname-reclaimed", t17a_ref, t17a_nat)

    # T17b (M-04): INSTALL_MASK stripping a shared lib already listed in binpkg NEEDED.ELF.2
    t17b_ref, t17b_nat = base / "t17b_ref", base / "t17b_nat"
    t17b_cfg_base, t17b_cfg_mask = base / "t17b_cfg_base", base / "t17b_cfg_mask"
    helpers["init_merged_usr_root"](t17b_ref)
    helpers["init_merged_usr_root"](t17b_nat)
    _write_cfg(t17b_cfg_base, profile_target, repos_txt, base, pkgdir, tmpdir)
    _write_cfg(
        t17b_cfg_mask, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_conf='INSTALL_MASK="/usr/lib64/libm04.so.1*"\n',
    )
    for side, r in (("ref", t17b_ref), ("nat", t17b_nat)):
        run_op(r, t17b_cfg_base, side, "merge", ["=dev-libs/deep-m04-1.0", "=app-misc/deep-m04-app-1.0"])
        run_op(r, t17b_cfg_mask, side, "merge", ["=dev-libs/deep-m04-2.0"])
    # Portage 3.0.83 copies binpkg build-info/NEEDED.ELF.2 verbatim even after INSTALL_MASK removes
    # libm04.so.1.0.0, whereas mortis-merge (M-04) refreshes NEEDED.ELF.2 to omit masked files.
    check_diff("T17b-m04-install-mask-needed-elf2", t17b_ref, t17b_nat, ignore_vdb_keys=("NEEDED.ELF.2",))
    m04_needed_nat = (t17b_nat / "var/db/pkg/dev-libs/deep-m04-2.0/NEEDED.ELF.2").read_text(errors="replace")
    if "libm04.so.1.0.0" in m04_needed_nat or "libm04.so.2.0.0" not in m04_needed_nat:
        failures.append(f"[T17b-m04] native NEEDED.ELF.2 did not strip masked libm04.so.1.0.0: {m04_needed_nat!r}")
    if not (t17b_nat / "usr/lib64/libm04.so.1.0.0").is_file():
        failures.append("[T17b-m04] expected preserved libm04.so.1.0.0 in native root")

    # T17c (M-06): `-binpkg-dostrip -binpkg-docompress` must NOT run instprep on source builds
    for side, r in (("ref", t11_ref), ("nat", t11_nat)):
        run_op(r, t11d_cfg, side, "merge", ["=app-misc/deep-src-nostrip-1.0"], use_binpkg=False)
    check_diff("T17c-m06-source-build-neg-binpkg-dostrip", t11_ref, t11_nat)

    # T17d (M-09): INSTALL_MASK persisted in VDB on pkg_preinst source build AND overrides stale binhost INSTALL_MASK
    t17d_ref, t17d_nat, t17d_cfg = base / "t17d_ref", base / "t17d_nat", base / "t17d_cfg"
    helpers["init_merged_usr_root"](t17d_ref)
    helpers["init_merged_usr_root"](t17d_nat)
    _write_cfg(
        t17d_cfg, profile_target, repos_txt, base, pkgdir, tmpdir,
        extra_conf='INSTALL_MASK="/usr/share/m09-drop/* /usr/share/m09-local/*"\n',
    )
    for side, r in (("ref", t17d_ref), ("nat", t17d_nat)):
        run_op(r, t17d_cfg, side, "merge", ["=app-misc/deep-m09-preinst-1.0"], use_binpkg=False)
        run_op(r, t17d_cfg, side, "merge", ["=app-misc/deep-m09-stale-1.0"], use_binpkg=True)
    check_diff("T17d-m09-install-mask-vdb-preinst-and-stale-binhost", t17d_ref, t17d_nat)
    for pf in ("deep-m09-preinst-1.0", "deep-m09-stale-1.0"):
        im_path = t17d_nat / "var/db/pkg/app-misc" / pf / "INSTALL_MASK"
        got_im = im_path.read_text(errors="replace").strip() if im_path.is_file() else None
        if got_im != "/usr/share/m09-drop/* /usr/share/m09-local/*":
            failures.append(f"[T17d-m09] {pf} native VDB/INSTALL_MASK={got_im!r}")

    # T17e (#43 / E3-01): LC_ALL=C.UTF-8 EAPI 8 lifecycle hooks (source + binpkg install, upgrade, unmerge)
    t17e_ref, t17e_nat, t17e_cfg = base / "t17e_ref", base / "t17e_nat", base / "t17e_cfg"
    helpers["init_merged_usr_root"](t17e_ref)
    helpers["init_merged_usr_root"](t17e_nat)
    _write_cfg(t17e_cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    lcall_env = {"LC_ALL": "C.UTF-8"}
    for side, r in (("ref", t17e_ref), ("nat", t17e_nat)):
        run_op(r, t17e_cfg, side, "merge", ["=app-misc/deep-lcall-1.0"], use_binpkg=False, extra_env=lcall_env)
        run_op(r, t17e_cfg, side, "merge", ["=app-misc/deep-lcall-2.0"], use_binpkg=False, extra_env=lcall_env)
        run_op(r, t17e_cfg, side, "unmerge", ["=app-misc/deep-lcall-2.0"], extra_env=lcall_env)
        run_op(r, t17e_cfg, side, "merge", ["=app-misc/deep-lcall-bin-1.0"], use_binpkg=True, extra_env=lcall_env)
        run_op(r, t17e_cfg, side, "merge", ["=app-misc/deep-lcall-bin-2.0"], use_binpkg=True, extra_env=lcall_env)
        run_op(r, t17e_cfg, side, "unmerge", ["=app-misc/deep-lcall-bin-2.0"], extra_env=lcall_env)
    check_diff("T17e-e301-lcall-utf8-eapi8-hooks-and-binpkg", t17e_ref, t17e_nat)
    for rel_log, want_lines in (
        ("usr/share/deep-lcall/hooks.log", ["postinst-1.0", "prerm-1.0", "postrm-1.0", "postinst-2.0", "prerm-2.0", "postrm-2.0"]),
        ("usr/share/deep-lcall-bin/hooks.log", ["bin-postinst-1.0", "bin-prerm-1.0", "bin-postrm-1.0", "bin-postinst-2.0", "bin-prerm-2.0", "bin-postrm-2.0"]),
    ):
        lp = t17e_nat / rel_log
        got_lines = lp.read_text(errors="replace").splitlines() if lp.is_file() else []
        if got_lines != want_lines:
            failures.append(f"[T17e-e301] {rel_log} mismatch: got={got_lines!r} want={want_lines!r}")

    _chmod_writable_tree(base)
    return failures
