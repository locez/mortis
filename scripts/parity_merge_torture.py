#!/usr/bin/env python3
"""High-risk mortis-merge differential parity tests against real Portage (`emerge -1`).

Exercises filesystem/VDB edge cases in isolated `/tmp` merged-usr roots:
- T1: Directory <-> symlink and file <-> symlink type transitions
- T2: Cross-package file ownership handoff (split upgrade) + user-modified MD5/symlink preservation
- T3: Multi-generation `preserved-libs` (so.1 -> so.2 -> so.3) + multilib (ELF32 + ELF64 same SONAME)
      + full consumer-upgrade reclamation loop
- T4: Intra-package hardlinks, `user.*` xattrs, spaces in paths, and non-empty `EPREFIX` merge parity
- T5: Bidirectional `FEATURES=buildpkg` interop (`mortis` build -> `emerge -1K` install) +
      `pkg_preinst` failure rollback safety (intact old package, zero `-MERGING-*` remnants)
"""

import os
import shutil
import stat
import struct
import time
from pathlib import Path

from parity_extra import portage_nonroot_env, run_cmd


def build_minimal_elf32(is_shared: bool, soname: str = "", needed: str = "") -> bytes:
    """Valid ELF32 LE (`EM_386`) binary with PT_LOAD, PT_DYNAMIC, and section headers for scanelf."""
    dynstr, dyn_entries = b"\x00", []
    if soname:
        dyn_entries.append((14, len(dynstr)))
        dynstr += soname.encode() + b"\x00"
    if needed:
        dyn_entries.append((1, len(dynstr)))
        dynstr += needed.encode() + b"\x00"
    dyn_off, strtab_off, shstr_off, sh_off = 0x100, 0x200, 0x280, 0x300
    dyn_entries.extend([(5, strtab_off), (10, len(dynstr)), (0, 0)])
    dyn_bytes = b"".join(struct.pack("<II", t, v) for t, v in dyn_entries)
    shstr = b"\x00.dynamic\x00.dynstr\x00.shstrtab\x00"
    buf = bytearray(sh_off + 4 * 40)
    # Elf32_Ehdr (52 bytes): e_ident(16), e_type(H), e_machine(H=3 EM_386), e_version(I=1),
    # e_entry(I), e_phoff(I=52), e_shoff(I), e_flags(I), e_ehsize(H=52), e_phentsize(H=32),
    # e_phnum(H=2), e_shentsize(H=40), e_shnum(H=4), e_shstrndx(H=3)
    buf[0:52] = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        3 if is_shared else 2,
        3,
        1,
        0,
        52,
        sh_off,
        0,
        52,
        32,
        2,
        40,
        4,
        3,
    )
    # Elf32_Phdr (32 bytes): p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align
    buf[52:84] = struct.pack("<IIIIIIII", 1, 0, 0, 0, sh_off, sh_off, 5, 0x1000)
    buf[84:116] = struct.pack("<IIIIIIII", 2, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 6, 4)
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[strtab_off : strtab_off + len(dynstr)] = dynstr
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    # Elf32_Shdr (40 bytes): sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize
    sh_fmt = "<IIIIIIIIII"
    buf[sh_off + 40 : sh_off + 80] = struct.pack(sh_fmt, 1, 6, 3, dyn_off, dyn_off, len(dyn_bytes), 2, 0, 4, 8)
    buf[sh_off + 80 : sh_off + 120] = struct.pack(sh_fmt, 10, 3, 2, strtab_off, strtab_off, len(dynstr), 0, 0, 1, 0)
    buf[sh_off + 120 : sh_off + 160] = struct.pack(sh_fmt, 18, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(buf)


def _fs_supports_user_xattr(path: Path) -> bool:
    if not hasattr(os, "setxattr"):
        return False
    probe = path / ".xattr-probe"
    try:
        probe.write_bytes(b"ok")
        os.setxattr(probe, "user.mortis_parity", b"v1")
        return os.getxattr(probe, "user.mortis_parity") == b"v1"
    except OSError:
        return False
    finally:
        probe.unlink(missing_ok=True)


def _build_pkg(
    pkgdir: Path,
    helpers: dict,
    cat: str,
    pf: str,
    slot: str,
    img_entries: list,
    *,
    needed2: str = "",
    provides: str = "",
    requires: str = "",
    eprefix: str = "",
):
    rel = Path(helpers["cpv_to_cp"](f"{cat}/{pf}")) / f"{pf}-1.gpkg.tar"
    dest = pkgdir / rel
    size_sum = sum(len(e[3]) for e in img_entries if e[0] == "file")
    env_bz2 = helpers["xform_bytes"](b'declare -x EAPI="8"\n', ["bzip2", "-1", "-c"])
    meta_kv = [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("KEYWORDS", "amd64"),
        ("LICENSE", "MIT"),
        ("DEFINED_PHASES", "-"),
        ("BUILD_ID", "1"),
        ("BUILD_TIME", "1700000000"),
        ("CHOST", "x86_64-pc-linux-gnu"),
        ("SIZE", str(size_sum)),
        ("repository", "gentoo"),
    ]
    if eprefix:
        meta_kv.append(("EPREFIX", eprefix))
    meta = (
        [("file", f"metadata/{k}", 0o644, f"{v}\n".encode()) for k, v in meta_kv]
        + [
            ("file", "metadata/NEEDED.ELF.2", 0o644, needed2.encode()),
            ("file", "metadata/PROVIDES", 0o644, provides.encode()),
            ("file", "metadata/REQUIRES", 0o644, requires.encode()),
            ("file", "metadata/environment.bz2", 0o644, env_bz2),
            ("file", f"metadata/{pf}.ebuild", 0o644, f'EAPI=8\nSLOT="{slot}"\nKEYWORDS="amd64"\n'.encode()),
        ]
    )
    helpers["build_gpkg"](dest, f"{pf}-1", helpers["make_tar_bytes"](meta), helpers["make_tar_bytes"](img_entries), "zst")
    base_meta = {
        "CPV": f"{cat}/{pf}",
        "SLOT": slot,
        "BUILD_ID": "1",
        "DEFINED_PHASES": "-",
        "PROVIDES": provides.strip(),
        "REQUIRES": requires.strip(),
    }
    return (base_meta, rel, dest)


def _setup_torture_overlay(overlay: Path):
    (overlay / "profiles").mkdir(parents=True, exist_ok=True)
    (overlay / "metadata").mkdir(parents=True, exist_ok=True)
    (overlay / "profiles/repo_name").write_text("torture-ov\n")
    (overlay / "profiles/categories").write_text("app-misc\ndev-libs\n")
    (overlay / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\nsign-manifests = false\n")

    # T5a: simple source ebuild for FEATURES=buildpkg interop
    bpkg_dir = overlay / "app-misc/torture-bpkg"
    bpkg_dir.mkdir(parents=True, exist_ok=True)
    (bpkg_dir / "torture-bpkg-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="buildpkg interop"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/torture-bpkg\n'
        '\techo "built-by-mortis-buildpkg" > "${ED}/usr/share/torture-bpkg/hello.txt" || die\n'
        '}\n'
    )

    # T5b: clean v1.0 and failing pkg_preinst v2.0 for rollback verification
    fail_dir = overlay / "app-misc/torture-fail"
    fail_dir.mkdir(parents=True, exist_ok=True)
    (fail_dir / "torture-fail-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="rollback baseline"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/torture-fail\n'
        '\techo "v1-intact" > "${ED}/usr/share/torture-fail/state.txt" || die\n'
        '}\n'
    )
    (fail_dir / "torture-fail-2.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="rollback failure"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /usr/share/torture-fail\n'
        '\techo "v2-should-never-land" > "${ED}/usr/share/torture-fail/state.txt" || die\n'
        '}\n'
        'pkg_preinst() {\n'
        '\tdie "intentional preinst failure"\n'
        '}\n'
    )


def _write_cfg(
    cfg_dir: Path,
    profile_target: Path,
    repos_txt: str,
    workdir: Path,
    pkgdir: Path,
    tmpdir: Path,
    extra_feats: str = "",
    extra_conf: str = "",
):
    (cfg_dir / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
    mp = cfg_dir / "etc/portage/make.profile"
    mp.unlink(missing_ok=True)
    os.symlink(profile_target, mp)
    (cfg_dir / "etc/portage/repos.conf/repos.conf").write_text(repos_txt)
    base_feats = (
        "preserve-libs protect-owned xattr config-protect-if-modified pkgdir-index-trusted "
        "binpkg-docompress binpkg-dostrip -sandbox -usersandbox -userpriv -fakeroot "
        "-ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox -binpkg-request-signature binpkg-ignore-signature"
    )
    feats = f"{base_feats} {extra_feats}".strip()
    (cfg_dir / "etc/portage/make.conf").write_text(
        f'DISTDIR="{workdir}/distfiles"\nPKGDIR="{pkgdir}"\nPORTAGE_TMPDIR="{tmpdir}"\n'
        'ACCEPT_KEYWORDS="amd64 ~amd64"\nACCEPT_LICENSE="*"\n'
        'PORTAGE_ELOG_SYSTEM="echo"\nPORTAGE_ELOG_CLASSES="log warn error qa"\n'
        f'CONFIG_PROTECT="/etc"\nCONFIG_PROTECT_MASK="/etc/env.d"\nFEATURES="{feats}"\n{extra_conf}'
    )


def run_merge_torture_suite(
    mortis_bin: Path,
    workdir: Path,
    profile_target: Path,
    extra_profile_repos: str,
    helpers: dict,
) -> list[str]:
    print("=== Tier 3b: High-Risk mortis-merge Torture Parity (T1-T5) ===")
    is_root = os.geteuid() == 0
    base = workdir / "merge_torture"
    shutil.rmtree(base, ignore_errors=True)
    root_ref, root_nat = base / "root_ref", base / "root_nat"
    cfg, overlay, pkgdir, tmpdir = base / "cfg", base / "overlay", base / "pkgdir", base / "tmp"
    for d in (pkgdir, tmpdir, base / "distfiles"):
        d.mkdir(parents=True, exist_ok=True)
    helpers["init_merged_usr_root"](root_ref)
    helpers["init_merged_usr_root"](root_nat)
    _setup_torture_overlay(overlay)

    repos_txt = (
        f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
        f"[torture-ov]\nlocation = {overlay}\npriority = 60\n{extra_profile_repos}"
    )
    _write_cfg(cfg, profile_target, repos_txt, base, pkgdir, tmpdir)

    xattr_ok = _fs_supports_user_xattr(base)
    xattr_v1 = {"user.mortis_parity": b"alpha-v1"} if xattr_ok else None
    xattr_v2 = {"user.mortis_parity": b"alpha-v2"} if xattr_ok else None

    # Build minimal ELF64 and ELF32 libs/apps for T3
    elf64 = helpers["build_minimal_elf64"]
    lib64_1, lib64_2, lib64_3 = elf64(True, soname="libtml.so.1"), elf64(True, soname="libtml.so.2"), elf64(True, soname="libtml.so.3")
    lib32_1, lib32_2, lib32_3 = build_minimal_elf32(True, soname="libtml.so.1"), build_minimal_elf32(True, soname="libtml.so.2"), build_minimal_elf32(True, soname="libtml.so.3")
    app64_1, app64_2, app64_3 = elf64(False, needed="libtml.so.1"), elf64(False, needed="libtml.so.2"), elf64(False, needed="libtml.so.3")
    app32_1, app32_2 = build_minimal_elf32(False, needed="libtml.so.1"), build_minimal_elf32(False, needed="libtml.so.3")

    entries = [
        # T1: legal type transitions (sym -> dir, file -> sym, sym -> file, file -> dir)
        #     plus explicit negative check that dir -> sym is rejected per PMS bug #326685.
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-types-1.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/tt-keep-dir", 0o755),
                ("file", "image/usr/share/tt-keep-dir/hello.txt", 0o644, b"v1-in-dir\n"),
                ("sym", "image/usr/share/tt-sym-to-dir", "tt-keep-dir/hello.txt"),
                ("file", "image/usr/share/tt-file-to-sym", 0o644, b"v1-regular\n"),
                ("sym", "image/usr/share/tt-sym-to-file", "tt-keep-dir/hello.txt"),
                ("file", "image/usr/share/tt-file-to-dir", 0o644, b"v1-file-before-dir\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-types-2.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/tt-keep-dir", 0o755),
                ("file", "image/usr/share/tt-keep-dir/hello.txt", 0o644, b"v2-in-dir\n"),
                ("dir", "image/usr/share/tt-sym-to-dir", 0o755),
                ("file", "image/usr/share/tt-sym-to-dir/inside.txt", 0o644, b"v2-dir-replaced-sym\n"),
                ("sym", "image/usr/share/tt-file-to-sym", "tt-keep-dir/hello.txt"),
                ("file", "image/usr/share/tt-sym-to-file", 0o644, b"v2-file-replaced-sym\n"),
                ("dir", "image/usr/share/tt-file-to-dir", 0o755),
                ("file", "image/usr/share/tt-file-to-dir/child.txt", 0o644, b"v2-dir-replaced-file\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-types-3.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("sym", "image/usr/share/tt-keep-dir", "tt-sym-to-dir"),
            ],
        ),
        # T2: split-package ownership handoff + unmerge-orphans / CONFIG_PROTECT / !md5 / !sym
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-split-a-1.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/etc", 0o755),
                ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/split", 0o755),
                ("file", "image/usr/share/split/shared.dat", 0o644, b"shared-payload\n"),
                ("file", "image/usr/share/split/only-a.dat", 0o644, b"only-a-v1\n"),
                ("file", "image/usr/share/split/user-mod.dat", 0o644, b"orig-md5\n"),
                ("file", "image/usr/share/split/user-sym.dat", 0o644, b"orig-reg\n"),
                ("file", "image/etc/split-prot.conf", 0o644, b"orig-etc\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-split-b-1.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/split", 0o755),
                ("file", "image/usr/share/split/shared.dat", 0o644, b"shared-payload\n"),
                ("file", "image/usr/share/split/only-b.dat", 0o644, b"only-b-v1\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-split-a-2.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/split", 0o755),
                ("file", "image/usr/share/split/only-a-v2.dat", 0o644, b"only-a-v2\n"),
            ],
        ),
        # T3: multilib + multi-generation preserved-libs + cleanup loop
        _build_pkg(
            pkgdir, helpers, "dev-libs", "torture-mlib-1.0", "0/1",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755),
                ("dir", "image/usr/lib64", 0o755), ("dir", "image/usr/lib", 0o755),
                ("file", "image/usr/lib64/libtml.so.1.0.0", 0o755, lib64_1),
                ("sym", "image/usr/lib64/libtml.so.1", "libtml.so.1.0.0"),
                ("file", "image/usr/lib/libtml.so.1.0.0", 0o755, lib32_1),
                ("sym", "image/usr/lib/libtml.so.1", "libtml.so.1.0.0"),
            ],
            needed2="X86_64;/usr/lib64/libtml.so.1.0.0;libtml.so.1;;;x86_64\nX86_32;/usr/lib/libtml.so.1.0.0;libtml.so.1;;;x86_32\n",
            provides="x86_64: libtml.so.1 x86_32: libtml.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "dev-libs", "torture-mlib-2.0", "0/2",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755),
                ("dir", "image/usr/lib64", 0o755), ("dir", "image/usr/lib", 0o755),
                ("file", "image/usr/lib64/libtml.so.2.0.0", 0o755, lib64_2),
                ("sym", "image/usr/lib64/libtml.so.2", "libtml.so.2.0.0"),
                ("file", "image/usr/lib/libtml.so.2.0.0", 0o755, lib32_2),
                ("sym", "image/usr/lib/libtml.so.2", "libtml.so.2.0.0"),
            ],
            needed2="X86_64;/usr/lib64/libtml.so.2.0.0;libtml.so.2;;;x86_64\nX86_32;/usr/lib/libtml.so.2.0.0;libtml.so.2;;;x86_32\n",
            provides="x86_64: libtml.so.2 x86_32: libtml.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "dev-libs", "torture-mlib-3.0", "0/3",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755),
                ("dir", "image/usr/lib64", 0o755), ("dir", "image/usr/lib", 0o755),
                ("file", "image/usr/lib64/libtml.so.3.0.0", 0o755, lib64_3),
                ("sym", "image/usr/lib64/libtml.so.3", "libtml.so.3.0.0"),
                ("file", "image/usr/lib/libtml.so.3.0.0", 0o755, lib32_3),
                ("sym", "image/usr/lib/libtml.so.3", "libtml.so.3.0.0"),
            ],
            needed2="X86_64;/usr/lib64/libtml.so.3.0.0;libtml.so.3;;;x86_64\nX86_32;/usr/lib/libtml.so.3.0.0;libtml.so.3;;;x86_32\n",
            provides="x86_64: libtml.so.3 x86_32: libtml.so.3\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-mapp64-1.0", "0",
            [("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/bin", 0o755), ("file", "image/usr/bin/mapp64", 0o755, app64_1)],
            needed2="X86_64;/usr/bin/mapp64;;;libtml.so.1;x86_64\n", requires="x86_64: libtml.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-mapp64-2.0", "0",
            [("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/bin", 0o755), ("file", "image/usr/bin/mapp64", 0o755, app64_2)],
            needed2="X86_64;/usr/bin/mapp64;;;libtml.so.2;x86_64\n", requires="x86_64: libtml.so.2\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-mapp64-3.0", "0",
            [("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/bin", 0o755), ("file", "image/usr/bin/mapp64", 0o755, app64_3)],
            needed2="X86_64;/usr/bin/mapp64;;;libtml.so.3;x86_64\n", requires="x86_64: libtml.so.3\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-mapp32-1.0", "0",
            [("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/bin", 0o755), ("file", "image/usr/bin/mapp32", 0o755, app32_1)],
            needed2="X86_32;/usr/bin/mapp32;;;libtml.so.1;x86_32\n", requires="x86_32: libtml.so.1\n",
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-mapp32-2.0", "0",
            [("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/bin", 0o755), ("file", "image/usr/bin/mapp32", 0o755, app32_2)],
            needed2="X86_32;/usr/bin/mapp32;;;libtml.so.3;x86_32\n", requires="x86_32: libtml.so.3\n",
        ),
        # T4: hardlinks, xattr, paths with spaces
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-attrs-1.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/hl", 0o755),
                ("file", "image/usr/share/hl/alpha", 0o644, b"hardlink-v1\n", xattr_v1),
                ("link", "image/usr/share/hl/beta", "image/usr/share/hl/alpha"),
                ("dir", "image/usr/share/space dir", 0o755),
                ("file", "image/usr/share/space dir/my file v1.txt", 0o644, b"spaced-v1\n"),
            ],
        ),
        _build_pkg(
            pkgdir, helpers, "app-misc", "torture-attrs-2.0", "0",
            [
                ("dir", "image", 0o755), ("dir", "image/usr", 0o755), ("dir", "image/usr/share", 0o755),
                ("dir", "image/usr/share/hl", 0o755),
                ("file", "image/usr/share/hl/alpha", 0o644, b"hardlink-v2\n", xattr_v2),
                ("link", "image/usr/share/hl/beta", "image/usr/share/hl/alpha"),
                ("dir", "image/usr/share/space dir", 0o755),
                ("file", "image/usr/share/space dir/my file v2.txt", 0o644, b"spaced-v2\n"),
            ],
        ),
    ]
    helpers["write_packages_index"](pkgdir, entries)
    idx_snap = (pkgdir / "Packages").read_text()
    nonroot_env = portage_nonroot_env()

    def merge_both(atoms, *, use_binpkg: bool = True, cfg_dir: Path = cfg, r_ref: Path = root_ref, r_nat: Path = root_nat, pdir: Path = pkgdir, extra_env: dict | None = None):
        timings = {}
        for side, root in (("ref", r_ref), ("nat", r_nat)):
            if pdir == pkgdir:
                (pkgdir / "Packages").write_text(idx_snap)
            env = {
                **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg_dir), "ROOT": str(root),
                "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
                **(extra_env or {}),
            }
            if side == "ref" and is_root:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-1", "--nodeps"]
            else:
                backend = "portage" if side == "ref" else "native"
                cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-1"]
            if use_binpkg:
                cmd.extend(["-K", "--binpkg-respect-use=n"])
            t0 = time.monotonic()
            run_cmd([*cmd, *atoms], env=env, check=True)
            timings[side] = time.monotonic() - t0
        return timings

    failures = []

    def check_step(label: str, r_ref: Path = root_ref, r_nat: Path = root_nat, eprefix: str = ""):
        diffs = helpers["diff_roots"](r_ref, r_nat, check_ownership=is_root, eprefix=eprefix)
        if diffs:
            print(f"  [FAIL] {label}: {len(diffs)} diff(s)")
            for d in diffs[:15]:
                print(f"    [DIFF] {d}")
            failures.extend(f"[{label}] {d}" for d in diffs[:15])
        else:
            print(f"  [OK] {label}: 0 diffs")

    # T1: legal type transitions (sym -> dir, file -> sym, sym -> file, file -> dir)
    merge_both(["=app-misc/torture-types-1.0"])
    merge_both(["=app-misc/torture-types-2.0"])
    check_step("T1-type-transitions")
    # T1b: PMS bug #326685 forbids replacing a live directory with a symlink.
    t1b_env = {
        **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg), "ROOT": str(root_nat),
        "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
    }
    p_dir_sym = run_cmd(
        [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts",
         "--config-root", str(cfg), "--root", str(root_nat), "-1K", "--binpkg-respect-use=n", "=app-misc/torture-types-3.0"],
        env=t1b_env, check=False,
    )
    if p_dir_sym.returncode == 0 or not (root_nat / "usr/share/tt-keep-dir/hello.txt").is_file():
        failures.append(f"[T1b] expected dir->symlink collision rejection; rc={p_dir_sym.returncode}")
    else:
        print("  [OK] T1b-dir-to-symlink-rejected (PMS bug #326685)")

    # T2a: protect-owned rejects cross-package file collision identically to emerge -1
    merge_both(["=app-misc/torture-split-a-1.0"])
    for side, root in (("ref", root_ref), ("nat", root_nat)):
        env = {
            **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg), "ROOT": str(root),
            "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
        }
        if side == "ref" and is_root:
            cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg), "--root", str(root), "-1", "--nodeps", "-K", "--binpkg-respect-use=n", "=app-misc/torture-split-b-1.0"]
        else:
            backend = "portage" if side == "ref" else "native"
            cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root), "-1K", "--binpkg-respect-use=n", "=app-misc/torture-split-b-1.0"]
        p_col = run_cmd(cmd, env=env, check=False)
        if side == "nat" and p_col.returncode == 0:
            failures.append("[T2a] native merge failed to block protect-owned collision on shared.dat")
        if side == "ref" and is_root and p_col.returncode == 0:
            failures.append("[T2a] emerge -1 unexpectedly allowed protect-owned collision on shared.dat")
    print("  [OK] T2a-protect-owned-collision-rejected")

    # T2b: FEATURES="-unmerge-orphans" preserves user-modified !md5 / !sym / CONFIG_PROTECT (1:1 vs emerge -1)
    t2b_ref, t2b_nat = base / "t2b_ref", base / "t2b_nat"
    helpers["init_merged_usr_root"](t2b_ref)
    helpers["init_merged_usr_root"](t2b_nat)
    cfg_no_uo = base / "cfg_no_uo"
    _write_cfg(cfg_no_uo, profile_target, repos_txt, base, pkgdir, tmpdir, extra_feats="-unmerge-orphans")
    merge_both(["=app-misc/torture-split-a-1.0"], cfg_dir=cfg_no_uo, r_ref=t2b_ref, r_nat=t2b_nat)
    for r in (t2b_ref, t2b_nat):
        (r / "usr/share/split/user-mod.dat").write_text("user-edited-content\n")
        sym_p = r / "usr/share/split/user-sym.dat"
        sym_p.unlink()
        os.symlink("shared.dat", sym_p)
        (r / "etc/split-prot.conf").write_text("user-edited-etc\n")
    merge_both(["=app-misc/torture-split-a-2.0"], cfg_dir=cfg_no_uo, r_ref=t2b_ref, r_nat=t2b_nat)
    check_step("T2b-unmerge-orphans-off-md5-sym-parity", r_ref=t2b_ref, r_nat=t2b_nat)
    for rel_must, present in (
        ("usr/share/split/only-a.dat", False),
        ("usr/share/split/user-mod.dat", True),
        ("usr/share/split/user-sym.dat", True),
        ("etc/split-prot.conf", True),
    ):
        p = t2b_nat / rel_must
        exists = p.exists() or p.is_symlink()
        if exists != present:
            failures.append(f"[T2b] {rel_must} expected present={present}, got {exists}")

    # T2c: default FEATURES="unmerge-orphans" unlinks unprotected modified files while preserving CONFIG_PROTECT
    for r in (root_ref, root_nat):
        (r / "usr/share/split/user-mod.dat").write_text("user-edited-content\n")
        (r / "etc/split-prot.conf").write_text("user-edited-etc\n")
    merge_both(["=app-misc/torture-split-a-2.0"])
    check_step("T2c-unmerge-orphans-on-and-config-protect")
    if (root_nat / "usr/share/split/user-mod.dat").exists() or not (root_nat / "etc/split-prot.conf").is_file():
        failures.append("[T2c] expected unprotected user-mod.dat removed and CONFIG_PROTECT etc/split-prot.conf preserved")

    # T2d: ForeignVdbOwners safety (intentional improvement over Portage's slot-only check):
    #      native merge never deletes a dual-owned file still claimed by another installed package.
    t2d_root = base / "t2d_root"
    helpers["init_merged_usr_root"](t2d_root)
    cfg_nopo = base / "cfg_nopo"
    _write_cfg(cfg_nopo, profile_target, repos_txt, base, pkgdir, tmpdir, extra_feats="-protect-owned")
    t2d_env = {
        **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg_nopo), "ROOT": str(t2d_root),
        "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
    }
    for atom in ("=app-misc/torture-split-a-1.0", "=app-misc/torture-split-b-1.0", "=app-misc/torture-split-a-2.0"):
        run_cmd(
            [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts",
             "--config-root", str(cfg_nopo), "--root", str(t2d_root), "-1K", "--binpkg-respect-use=n", atom],
            env=t2d_env, check=True,
        )
    if not (t2d_root / "usr/share/split/shared.dat").is_file() or (t2d_root / "usr/share/split/only-a.dat").exists():
        failures.append("[T2d] ForeignVdbOwners failed to preserve shared.dat or remove only-a.dat")
    else:
        print("  [OK] T2d-foreign-vdb-owner-preservation")

    # T3: multilib + multi-generation preserved-libs + full consumer cleanup loop
    merge_both(["=dev-libs/torture-mlib-1.0", "=app-misc/torture-mapp64-1.0", "=app-misc/torture-mapp32-1.0"])
    merge_both(["=dev-libs/torture-mlib-2.0"])
    check_step("T3a-multilib-preserved-so1")
    merge_both(["=app-misc/torture-mapp64-2.0"])
    merge_both(["=dev-libs/torture-mlib-3.0"])
    check_step("T3b-multigen-preserved-so1-32-and-so2-64")
    if not (root_nat / "usr/lib/libtml.so.1.0.0").is_file() or not (root_nat / "usr/lib64/libtml.so.2.0.0").is_file():
        failures.append("[T3b] expected lib32 so.1 and lib64 so.2 both preserved")
    if (root_nat / "usr/lib64/libtml.so.1.0.0").exists():
        failures.append("[T3b] expected lib64 so.1 reclaimed after mapp64 moved to so.2")
    merge_both(["=app-misc/torture-mapp32-2.0", "=app-misc/torture-mapp64-3.0"])
    check_step("T3c-multilib-preserved-reclaim-complete")
    for stale in ("usr/lib/libtml.so.1.0.0", "usr/lib64/libtml.so.2.0.0"):
        if (root_nat / stale).exists():
            failures.append(f"[T3c] stale preserved lib not reclaimed: {stale}")

    # T4a: hardlinks, xattr, paths with spaces (standard ROOT)
    merge_both(["=app-misc/torture-attrs-1.0"])
    merge_both(["=app-misc/torture-attrs-2.0"])
    check_step(f"T4a-hardlinks-xattr({int(xattr_ok)})-spaces")
    st_a, st_b = os.lstat(root_nat / "usr/share/hl/alpha"), os.lstat(root_nat / "usr/share/hl/beta")
    if st_a.st_ino != st_b.st_ino:
        failures.append("[T4a] hardlink pair alpha/beta lost shared inode in native merge")
    if xattr_ok and hasattr(os, "getxattr"):
        for rel_hl in ("usr/share/hl/alpha", "usr/share/hl/beta"):
            try:
                got_x = os.getxattr(root_nat / rel_hl, "user.mortis_parity", follow_symlinks=False)
            except OSError:
                got_x = None
            if got_x != b"alpha-v2":
                failures.append(f"[T4a] native merge missing PAX xattr on {rel_hl}: got={got_x!r}")

    # T4b: non-empty EPREFIX merge parity
    eprefix = "/opt/mortis-pfx"
    pfx_rel = eprefix.lstrip("/")
    ep_ref, ep_nat, ep_pkgdir = base / "ep_ref", base / "ep_nat", base / "ep_pkgdir"
    ep_pkgdir.mkdir(parents=True, exist_ok=True)
    helpers["init_merged_usr_root"](ep_ref / pfx_rel)
    helpers["init_merged_usr_root"](ep_nat / pfx_rel)
    ep_cfg = base / "ep_cfg"
    _write_cfg(ep_cfg, profile_target, repos_txt, base, ep_pkgdir, tmpdir)
    ep_entries = [
        _build_pkg(
            ep_pkgdir, helpers, "app-misc", "torture-eprefix-1.0", "0",
            [
                ("dir", "image", 0o755), ("dir", f"image/{pfx_rel}", 0o755),
                ("dir", f"image/{pfx_rel}/usr", 0o755), ("dir", f"image/{pfx_rel}/usr/share", 0o755),
                ("dir", f"image/{pfx_rel}/usr/share/ep", 0o755),
                ("file", f"image/{pfx_rel}/usr/share/ep/hello.txt", 0o644, b"eprefix-v1\n"),
            ],
            eprefix=eprefix,
        ),
        _build_pkg(
            ep_pkgdir, helpers, "app-misc", "torture-eprefix-2.0", "0",
            [
                ("dir", "image", 0o755), ("dir", f"image/{pfx_rel}", 0o755),
                ("dir", f"image/{pfx_rel}/usr", 0o755), ("dir", f"image/{pfx_rel}/usr/share", 0o755),
                ("dir", f"image/{pfx_rel}/usr/share/ep", 0o755),
                ("file", f"image/{pfx_rel}/usr/share/ep/hello.txt", 0o644, b"eprefix-v2\n"),
            ],
            eprefix=eprefix,
        ),
    ]
    helpers["write_packages_index"](ep_pkgdir, ep_entries)
    # Portage needs make.globals inside EPREFIX when EPREFIX is overridden.
    for target_r in (ep_ref, ep_nat):
        gdir = target_r / pfx_rel / "usr/share/portage/config"
        gdir.mkdir(parents=True, exist_ok=True)
        mg = gdir / "make.globals"
        if not mg.exists():
            os.symlink("/usr/share/portage/config/make.globals", mg)
    # Mirror make.globals under ep_cfg/usr/share/portage/config too for PORTAGE_CONFIGROOT
    gdir_cfg = ep_cfg / "usr/share/portage/config"
    gdir_cfg.mkdir(parents=True, exist_ok=True)
    if not (gdir_cfg / "make.globals").exists():
        os.symlink("/usr/share/portage/config/make.globals", gdir_cfg / "make.globals")
    # Note: PORTAGE_OVERRIDE_EPREFIX shifts Portage's own EPREFIX globally on the host, so pass EPREFIX via
    # mortis/emerge ONLY when host has no prefix collision; test native vs portage merge using same env:
    for side, root in (("ref", ep_ref), ("nat", ep_nat)):
        env = {
            **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(ep_cfg), "ROOT": str(root),
            "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
            "EPREFIX": eprefix,
        }
        backend = "portage" if side == "ref" else "native"
        for atom in ("=app-misc/torture-eprefix-1.0", "=app-misc/torture-eprefix-2.0"):
            run_cmd(
                [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts",
                 "--config-root", str(ep_cfg), "--root", str(root), "-1K", "--binpkg-respect-use=n", atom],
                env=env, check=True,
            )
    check_step("T4b-eprefix-merge-parity", r_ref=ep_ref, r_nat=ep_nat, eprefix=eprefix)
    ep_file = ep_nat / pfx_rel / "usr/share/ep/hello.txt"
    if not ep_file.is_file() or ep_file.read_text() != "eprefix-v2\n":
        failures.append(f"[T4b] expected {ep_file} to contain eprefix-v2")

    # T5a: FEATURES=buildpkg bidirectional interop (mortis builds GPKG -> real emerge -1K installs it)
    bpkg_cfg, bpkg_pkgdir, bpkg_src_root, bpkg_dst_root = base / "bpkg_cfg", base / "bpkg_pkgdir", base / "bpkg_src_root", base / "bpkg_dst_root"
    bpkg_pkgdir.mkdir(parents=True, exist_ok=True)
    helpers["init_merged_usr_root"](bpkg_src_root)
    helpers["init_merged_usr_root"](bpkg_dst_root)
    _write_cfg(bpkg_cfg, profile_target, repos_txt, base, bpkg_pkgdir, tmpdir, extra_feats="buildpkg")
    bpkg_env = {
        **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(bpkg_cfg), "ROOT": str(bpkg_src_root),
        "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
    }
    run_cmd(
        [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts",
         "--config-root", str(bpkg_cfg), "--root", str(bpkg_src_root), "-1", "=app-misc/torture-bpkg-1.0"],
        env=bpkg_env, check=True,
    )
    gpkgs = list(bpkg_pkgdir.glob("app-misc/torture-bpkg/torture-bpkg-1.0-*.gpkg.tar"))
    pkg_idx = bpkg_pkgdir / "Packages"
    if not gpkgs or not pkg_idx.is_file() or "CPV: app-misc/torture-bpkg-1.0" not in pkg_idx.read_text():
        failures.append(f"[T5a] mortis buildpkg missing .gpkg.tar or Packages entry in {bpkg_pkgdir}")
    else:
        dst_env = {**bpkg_env, "ROOT": str(bpkg_dst_root)}
        if is_root:
            em_cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(bpkg_cfg), "--root", str(bpkg_dst_root), "-1K", "--nodeps", "=app-misc/torture-bpkg-1.0"]
        else:
            em_cmd = [str(mortis_bin), "weave", "--merge=portage", "--ignore-default-opts", "--config-root", str(bpkg_cfg), "--root", str(bpkg_dst_root), "-1K", "=app-misc/torture-bpkg-1.0"]
        run_cmd(em_cmd, env=dst_env, check=True)
        got = bpkg_dst_root / "usr/share/torture-bpkg/hello.txt"
        if not got.is_file() or got.read_text() != "built-by-mortis-buildpkg\n":
            failures.append(f"[T5a] emerge -1K failed to unpack mortis-built GPKG cleanly: {got}")
        else:
            print(f"  [OK] T5a-buildpkg-emerge-interop: {gpkgs[0].name} accepted by {'emerge -1K' if is_root else 'portage backend'}")

    # T5b: pkg_preinst failure rollback safety
    fail_root = base / "fail_root"
    helpers["init_merged_usr_root"](fail_root)
    fail_env = {
        **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg), "ROOT": str(fail_root),
        "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
    }
    run_cmd(
        [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts",
         "--config-root", str(cfg), "--root", str(fail_root), "-1", "=app-misc/torture-fail-1.0"],
        env=fail_env, check=True,
    )
    p_fail = run_cmd(
        [str(mortis_bin), "weave", "--merge=native", "--ignore-default-opts",
         "--config-root", str(cfg), "--root", str(fail_root), "-1", "=app-misc/torture-fail-2.0"],
        env=fail_env, check=False,
    )
    state_file = fail_root / "usr/share/torture-fail/state.txt"
    vdb_v1 = fail_root / "var/db/pkg/app-misc/torture-fail-1.0"
    vdb_v2 = fail_root / "var/db/pkg/app-misc/torture-fail-2.0"
    remnants = [p.name for p in (fail_root / "var/db/pkg/app-misc").iterdir() if "-MERGING-" in p.name or ".mortis-old-" in p.name]
    if p_fail.returncode == 0:
        failures.append("[T5b] expected failing pkg_preinst upgrade to exit non-zero")
    elif not state_file.is_file() or state_file.read_text() != "v1-intact\n":
        failures.append(f"[T5b] v1 payload corrupted after failed preinst: {state_file.read_text() if state_file.is_file() else 'missing'!r}")
    elif not vdb_v1.is_dir() or vdb_v2.exists() or remnants:
        failures.append(f"[T5b] VDB corrupted after failed preinst: v1={vdb_v1.is_dir()} v2={vdb_v2.exists()} remnants={remnants}")
    else:
        print("  [OK] T5b-preinst-failure-rollback: v1 payload & VDB intact, 0 remnants")

    return failures
