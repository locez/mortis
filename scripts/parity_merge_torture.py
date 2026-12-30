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
- T12: Merged-usr internal collision (`/bin/foo -> /usr/bin/foo` + `/usr/bin/foo`) without `ELOOP`
- T13: Directory symlink unmerge protection (`/opt/shared -> real` foreign/non-empty) + `UNINSTALL_IGNORE`
- T14: Transitive `preserved-libs` (`app -> libfoo.so.1 -> libbar.so.1`), hardlinked SONAME alias,
       and `gcc`-style `env.d` LDPATH update before preserved-lib pruning
- T15: Consolidated-only `#format=1` VDB (`delete_individual=True`) upgrade/unmerge,
       `FEATURES=suidctl` zero-hook SUID stripping, and `SkipConfMem` `merge-use-vdb` handoff to Portage
- T16: Real Gentoo Prefix (`ROOT` + `EPREFIX=/opt/gentoo`) `CONFIG_PROTECT`, `preserved-libs`,
       `mortis belongs`, `@module-rebuild`, and cross-process Portage `fcntl.lockf` lock contention
"""

import io
import json
import os
import shutil
import stat
import struct
import tarfile
import time
from pathlib import Path

from parity_extra import portage_nonroot_env, run_cmd, run_parallel_buffered
from parity_sync import _hold_portage_lock_subprocess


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
    defined_phases: str = "-",
    ebuild_body: str | None = None,
    env_extra: str = "",
    repo: str = "gentoo",
    img_tar_bytes: bytes | None = None,
):
    rel = Path(helpers["cpv_to_cp"](f"{cat}/{pf}")) / f"{pf}-1.gpkg.tar"
    dest = pkgdir / rel
    size_sum = sum(len(e[3]) for e in img_entries if e[0] == "file")
    env_src = f'declare -x EAPI="8"\n{env_extra}'.encode()
    env_bz2 = helpers["xform_bytes"](env_src, ["bzip2", "-1", "-c"])
    meta_kv = [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("EAPI", "8"),
        ("KEYWORDS", "amd64"),
        ("LICENSE", "MIT"),
        ("DEFINED_PHASES", defined_phases),
        ("BUILD_ID", "1"),
        ("BUILD_TIME", "1700000000"),
        ("CHOST", "x86_64-pc-linux-gnu"),
        ("SIZE", str(size_sum)),
        ("repository", repo),
    ]
    if eprefix:
        meta_kv.append(("EPREFIX", eprefix))
    eb_text = ebuild_body if ebuild_body is not None else f'EAPI=8\nSLOT="{slot}"\nKEYWORDS="amd64"\n'
    meta = (
        [("file", f"metadata/{k}", 0o644, f"{v}\n".encode()) for k, v in meta_kv]
        + [
            ("file", "metadata/NEEDED.ELF.2", 0o644, needed2.encode()),
            ("file", "metadata/PROVIDES", 0o644, provides.encode()),
            ("file", "metadata/REQUIRES", 0o644, requires.encode()),
            ("file", "metadata/environment.bz2", 0o644, env_bz2),
            ("file", f"metadata/{pf}.ebuild", 0o644, eb_text.encode()),
        ]
    )
    img_tar = img_tar_bytes if img_tar_bytes is not None else helpers["make_tar_bytes"](img_entries)
    helpers["build_gpkg"](dest, f"{pf}-1", helpers["make_tar_bytes"](meta), img_tar, "zst")
    base_meta = {
        "CPV": f"{cat}/{pf}",
        "SLOT": slot,
        "BUILD_ID": "1",
        "DEFINED_PHASES": defined_phases,
        "REPO": repo,
        "PROVIDES": provides.strip(),
        "REQUIRES": requires.strip(),
    }
    return (base_meta, rel, dest)


def _setup_torture_overlay(overlay: Path):
    (overlay / "profiles").mkdir(parents=True, exist_ok=True)
    (overlay / "metadata").mkdir(parents=True, exist_ok=True)
    (overlay / "profiles/repo_name").write_text("torture-ov\n")
    (overlay / "profiles/categories").write_text("app-misc\ndev-libs\nsys-kernel\n")
    (overlay / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\nsign-manifests = false\n")

    # T16d: kernel module package in overlay so `@module-rebuild` resolves cleanly under Prefix
    kmod_dir = overlay / "sys-kernel/torture-pfx-mod"
    kmod_dir.mkdir(parents=True, exist_ok=True)
    (kmod_dir / "torture-pfx-mod-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="Prefix module-rebuild parity"\nSLOT="0"\nKEYWORDS="amd64 ~amd64"\n'
        'LICENSE="MIT"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '\tdodir /lib/modules/6.12/extra\n'
        '\techo "kmod" > "${ED}/lib/modules/6.12/extra/pfxmod.ko" || die\n'
        '}\n'
    )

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
    jobs: int = 1,
) -> list[str]:
    print("=== Tier 3b: High-Risk mortis-merge Torture Parity (T1-T5, T12-T16) ===")
    is_root = os.geteuid() == 0
    base = workdir / "merge_torture"
    shutil.rmtree(base, ignore_errors=True)
    root_ref, root_nat = base / "root_ref", base / "root_nat"
    cfg, overlay, pkgdir, tmpdir, tmpdir_t12 = (
        base / "cfg", base / "overlay", base / "pkgdir", base / "tmp", base / "tmp_t12_t16",
    )
    for d in (pkgdir, tmpdir, tmpdir_t12, base / "distfiles"):
        d.mkdir(parents=True, exist_ok=True)
    helpers["init_merged_usr_root"](root_ref)
    helpers["init_merged_usr_root"](root_nat)
    _setup_torture_overlay(overlay)

    repos_txt = (
        f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
        f"[torture-ov]\nlocation = {overlay}\npriority = 60\n{extra_profile_repos}"
    )
    _write_cfg(cfg, profile_target, repos_txt, base, pkgdir, tmpdir)
    nonroot_env = portage_nonroot_env()

    tasks = [
        lambda: _run_merge_torture_t1_t5(
            mortis_bin, base, root_ref, root_nat, cfg, pkgdir, tmpdir,
            profile_target, repos_txt, helpers, is_root, nonroot_env,
        ),
        lambda: _run_merge_torture_t12_t16(
            mortis_bin, base, profile_target, repos_txt, tmpdir_t12, helpers, is_root, nonroot_env
        ),
    ]
    failures: list[str] = []
    for res in run_parallel_buffered(tasks, min(jobs, 2)):
        failures.extend(res)
    return failures


def _run_merge_torture_t1_t5(
    mortis_bin: Path,
    base: Path,
    root_ref: Path,
    root_nat: Path,
    cfg: Path,
    pkgdir: Path,
    tmpdir: Path,
    profile_target: Path,
    repos_txt: str,
    helpers: dict,
    is_root: bool,
    nonroot_env: dict,
) -> list[str]:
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

    def check_step(label: str, r_ref: Path = root_ref, r_nat: Path = root_nat, eprefix: str = "", check_xattrs: bool = True):
        diffs = helpers["diff_roots"](r_ref, r_nat, check_ownership=is_root, eprefix=eprefix, check_xattrs=check_xattrs)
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
    # Note: Portage 3.0.83's `portage/gpkg.py` unpacks GPKGs via Python's stdlib
    # `tarfile.extract()`, which drops PAX `SCHILY.xattr.*` headers, whereas
    # `mortis-merge` preserves them; skip xattr equality in `diff_roots` here and
    # assert the preserved `user.mortis_parity` xattr directly on `root_nat` below.
    merge_both(["=app-misc/torture-attrs-1.0"])
    merge_both(["=app-misc/torture-attrs-2.0"])
    check_step(f"T4a-hardlinks-xattr({int(xattr_ok)})-spaces", check_xattrs=False)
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


def _run_merge_torture_t12_t16(
    mortis_bin: Path,
    base: Path,
    profile_target: Path,
    repos_txt: str,
    tmpdir: Path,
    helpers: dict,
    is_root: bool,
    nonroot_env: dict,
) -> list[str]:
    """T12-T16 differential parity scenarios against real Portage 3.0.83."""
    failures: list[str] = []
    elf64 = helpers["build_minimal_elf64"]

    def fail(tag: str, msg: str):
        print(f"  [FAIL] {tag}: {msg}")
        failures.append(f"[{tag}] {msg}")

    def make_env(cfg_dir: Path, root: Path, extra_env: dict | None = None) -> dict[str, str]:
        env = {
            **os.environ, **nonroot_env,
            "PORTAGE_CONFIGROOT": str(cfg_dir), "ROOT": str(root),
            "PORTAGE_TMPDIR": str(tmpdir),
            "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
        }
        env.pop("EPREFIX", None)
        env.pop("PORTAGE_OVERRIDE_EPREFIX", None)
        if extra_env:
            env.update(extra_env)
        return env

    def run_side(
        side: str, op: str, atoms: list[str], *,
        cfg_dir: Path, root: Path, use_binpkg: bool = True,
        extra_env: dict | None = None, check: bool = True, force_portage_backend: bool = False,
    ):
        env = make_env(cfg_dir, root, extra_env)
        if op == "merge":
            if side == "ref" and is_root and not force_portage_backend:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-1", "--nodeps"]
            else:
                backend = "portage" if (side == "ref" or force_portage_backend) else "native"
                cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-1"]
            if use_binpkg:
                cmd.extend(["-K", "--binpkg-respect-use=n"])
        elif op == "unmerge":
            if side == "ref" and is_root and not force_portage_backend:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-c"]
            else:
                backend = "portage" if (side == "ref" or force_portage_backend) else "native"
                cmd = [str(mortis_bin), "prune", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-c"]
        else:
            raise ValueError(op)
        return run_cmd([*cmd, *atoms], env=env, check=check)

    def check_diff(label: str, r_ref: Path, r_nat: Path, *, eprefix: str = "", ignore_vdb_keys: tuple[str, ...] = ()):
        diffs = helpers["diff_roots"](r_ref, r_nat, check_ownership=is_root, eprefix=eprefix, ignore_vdb_keys=ignore_vdb_keys)
        if diffs:
            print(f"  [FAIL] {label}: {len(diffs)} diff(s)")
            for d in diffs[:15]:
                print(f"    [DIFF] {d}")
            failures.extend(f"[{label}] {d}" for d in diffs[:15])
        else:
            print(f"  [OK] {label}: 0 diffs")

    def img_with_dirs(items: list) -> list:
        """Prepend deduplicated ancestor `dir` entries (0o755) for all image entries."""
        dirs, seen = [], set()
        for item in items:
            cur = ""
            parts = item[1].split("/")
            limit = len(parts) if item[0] == "dir" else len(parts) - 1
            for part in parts[:limit]:
                cur = f"{cur}/{part}" if cur else part
                if cur not in seen:
                    seen.add(cur)
                    dirs.append(("dir", cur, 0o755))
        return dirs + [it for it in items if it[0] != "dir"]

    def make_so_pkg(pdir: Path, cat: str, pf: str, slot: str, lib_dir: str, soname: str, payload: bytes, *, needed: str = "", eprefix: str = ""):
        so_ver = f"{soname}.0.0"
        rel_dir = lib_dir.lstrip("/")
        return _build_pkg(
            pdir, helpers, cat, pf, slot,
            img_with_dirs([
                ("file", f"image/{rel_dir}/{so_ver}", 0o755, payload),
                ("sym", f"image/{rel_dir}/{soname}", so_ver),
            ]),
            eprefix=eprefix,
            needed2=f"X86_64;{lib_dir}/{so_ver};{soname};;{needed};x86_64\n",
            provides=f"x86_64: {soname}\n",
            requires=f"x86_64: {needed}\n" if needed else "",
        )

    def make_app_pkg(pdir: Path, pf: str, bin_path: str, payload: bytes, needed: str, *, eprefix: str = ""):
        return _build_pkg(
            pdir, helpers, "app-misc", pf, "0",
            img_with_dirs([("file", f"image/{bin_path.lstrip('/')}", 0o755, payload)]),
            eprefix=eprefix,
            needed2=f"X86_64;{bin_path};;;{needed};x86_64\n",
            requires=f"x86_64: {needed}\n",
        )

    # Build shared GPKG catalog for T12-T15 (non-Prefix).
    t12_pkgdir = base / "t12_t15_pkgdir"
    t12_pkgdir.mkdir(parents=True, exist_ok=True)
    lib_hl1, lib_hl2 = elf64(True, soname="libthl.so.1"), elf64(True, soname="libthl.so.2")

    vdb1_hooks = (
        'pkg_prerm() {\n'
        '    mkdir -p "${EROOT}/usr/share" || die\n'
        '    echo "prerm-${PF}" >> "${EROOT}/usr/share/vdb1-hooks.log" || die\n'
        '}\n'
        'pkg_postrm() {\n'
        '    mkdir -p "${EROOT}/usr/share" || die\n'
        '    echo "postrm-${PF}" >> "${EROOT}/usr/share/vdb1-hooks.log" || die\n'
        '}\n'
    )
    vdb1_eb = f'EAPI=8\nSLOT="2"\nKEYWORDS="amd64"\n{vdb1_hooks}'

    def make_hl_so_tar(soname_ver: str, soname_link: str, payload: bytes) -> bytes:
        """Build a tar with matching 0o755 mode on both the target file and its hardlink (like GNU tar)."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for d in ("image", "image/usr", "image/usr/lib64"):
                ti = tarfile.TarInfo(d)
                ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, 0o755, 1_700_000_000
                tf.addfile(ti)
            f_ti = tarfile.TarInfo(f"image/usr/lib64/{soname_ver}")
            f_ti.type, f_ti.mode, f_ti.size, f_ti.mtime = tarfile.REGTYPE, 0o755, len(payload), 1_700_000_000
            tf.addfile(f_ti, io.BytesIO(payload))
            l_ti = tarfile.TarInfo(f"image/usr/lib64/{soname_link}")
            l_ti.type, l_ti.mode, l_ti.mtime, l_ti.linkname = tarfile.LNKTYPE, 0o755, 1_700_000_000, f"image/usr/lib64/{soname_ver}"
            tf.addfile(l_ti)
        return buf.getvalue()

    t12_entries = [
        # T12: merged-usr internal collision (/bin/foo -> /usr/bin/foo + /usr/bin/foo)
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-musr-coll-1.0", "0", img_with_dirs([
            ("file", "image/usr/bin/musr-foo", 0o755, b"real-binary\n"),
            ("sym", "image/bin/musr-foo", "/usr/bin/musr-foo"),
        ])),
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-musr-live-1.0", "0", img_with_dirs([
            ("file", "image/usr/bin/musr-live", 0o755, b"intact-v1\n"),
        ])),
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-musr-live-2.0", "0", img_with_dirs([
            ("file", "image/usr/bin/musr-live", 0o755, b"v2-binary\n"),
            ("sym", "image/bin/musr-live", "/usr/bin/musr-live"),
        ])),
        # T13: directory symlink unmerge protection (bug #326685) + UNINSTALL_IGNORE
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-dirsym-a-1.0", "0", img_with_dirs([
            ("file", "image/opt/real-foreign/a.txt", 0o644, b"from-a\n"),
            ("sym", "image/opt/shared-foreign", "real-foreign"),
            ("dir", "image/opt/real-empty", 0o755),
            ("sym", "image/opt/shared-empty", "real-empty"),
            ("file", "image/opt/ignored/keep.ko", 0o644, b"ignored-opt\n"),
            ("file", "image/lib/modules/6.12/keep.ko", 0o644, b"ignored-kmod\n"),
        ])),
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-dirsym-b-1.0", "0", img_with_dirs([
            # Installed THROUGH the directory symlink `/opt/shared-foreign` (matching bug #326685).
            ("file", "image/opt/shared-foreign/b.txt", 0o644, b"from-b\n"),
        ])),
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-dirsym-unowned-1.0", "0", img_with_dirs([
            ("file", "image/opt/real-unowned/a.txt", 0o644, b"from-a\n"),
            ("sym", "image/opt/shared-unowned", "real-unowned"),
        ])),
        # T14a: transitive preserved-libs (app -> libtfoo.so.1 -> libtbar.so.1)
        make_so_pkg(t12_pkgdir, "dev-libs", "torture-bar-1.0", "0/1", "/usr/lib64", "libtbar.so.1", elf64(True, soname="libtbar.so.1")),
        make_so_pkg(t12_pkgdir, "dev-libs", "torture-bar-2.0", "0/2", "/usr/lib64", "libtbar.so.2", elf64(True, soname="libtbar.so.2")),
        make_so_pkg(t12_pkgdir, "dev-libs", "torture-foo-1.0", "0/1", "/usr/lib64", "libtfoo.so.1", elf64(True, soname="libtfoo.so.1", needed="libtbar.so.1"), needed="libtbar.so.1"),
        make_so_pkg(t12_pkgdir, "dev-libs", "torture-foo-2.0", "0/2", "/usr/lib64", "libtfoo.so.2", elf64(True, soname="libtfoo.so.2")),
        make_app_pkg(t12_pkgdir, "torture-tapp-1.0", "/usr/bin/tapp", elf64(False, needed="libtfoo.so.1"), "libtfoo.so.1"),
        make_app_pkg(t12_pkgdir, "torture-tapp-2.0", "/usr/bin/tapp", elf64(False, needed="libtfoo.so.2"), "libtfoo.so.2"),
        # T14b: hardlinked SONAME alias
        _build_pkg(
            t12_pkgdir, helpers, "dev-libs", "torture-hlsoname-1.0", "0/1",
            [("file", "image/usr/lib64/libthl.so.1.0.0", 0o755, lib_hl1)],
            needed2="X86_64;/usr/lib64/libthl.so.1.0.0;libthl.so.1;;;x86_64\nX86_64;/usr/lib64/libthl.so.1;libthl.so.1;;;x86_64\n",
            provides="x86_64: libthl.so.1\n",
            img_tar_bytes=make_hl_so_tar("libthl.so.1.0.0", "libthl.so.1", lib_hl1),
        ),
        _build_pkg(
            t12_pkgdir, helpers, "dev-libs", "torture-hlsoname-2.0", "0/2",
            [("file", "image/usr/lib64/libthl.so.2.0.0", 0o755, lib_hl2)],
            needed2="X86_64;/usr/lib64/libthl.so.2.0.0;libthl.so.2;;;x86_64\nX86_64;/usr/lib64/libthl.so.2;libthl.so.2;;;x86_64\n",
            provides="x86_64: libthl.so.2\n",
            img_tar_bytes=make_hl_so_tar("libthl.so.2.0.0", "libthl.so.2", lib_hl2),
        ),
        make_app_pkg(t12_pkgdir, "torture-hlapp-1.0", "/usr/bin/hlapp", elf64(False, needed="libthl.so.1"), "libthl.so.1"),
        make_app_pkg(t12_pkgdir, "torture-hlapp-2.0", "/usr/bin/hlapp", elf64(False, needed="libthl.so.2"), "libthl.so.2"),
        # T14c: gcc-style env.d LDPATH upgrade before preserved-lib prune (VDB-7)
        *(
            _build_pkg(
                t12_pkgdir, helpers, "sys-devel", f"torture-gcc-{ver}.0", "0",
                img_with_dirs([
                    ("file", "image/etc/env.d/05gcc-torture", 0o644, f'LDPATH="/usr/lib/gcc/torture/{ver}"\n'.encode()),
                    ("file", f"image/usr/lib/gcc/torture/{ver}/libtgcc.so.1", 0o755, elf64(True, soname="libtgcc.so.1")),
                ]),
                needed2=f"X86_64;/usr/lib/gcc/torture/{ver}/libtgcc.so.1;libtgcc.so.1;;;x86_64\n",
                provides="x86_64: libtgcc.so.1\n",
            )
            for ver in ("1", "2")
        ),
        make_app_pkg(t12_pkgdir, "torture-gccapp-1.0", "/usr/bin/gccapp", elf64(False, needed="libtgcc.so.1"), "libtgcc.so.1"),
        # T15a: consolidated-only #format=1 VDB (SLOT="2" + prerm/postrm in environment.bz2)
        *(
            _build_pkg(
                t12_pkgdir, helpers, "app-misc", f"torture-vdb1-{ver}.0", "2",
                img_with_dirs([("file", "image/usr/share/vdb1.txt", 0o644, f"vdb1-v{ver}\n".encode())]),
                defined_phases="prerm postrm", ebuild_body=vdb1_eb, env_extra=vdb1_hooks,
            )
            for ver in ("1", "2")
        ),
        # T15b: zero-hook FEATURES=suidctl SUID stripping
        _build_pkg(t12_pkgdir, helpers, "app-misc", "torture-suid-1.0", "0", img_with_dirs([
            ("file", "image/usr/bin/suid-allowed", 0o4755, b"#!/bin/sh\n"),
            ("file", "image/usr/bin/suid-denied", 0o4755, b"#!/bin/sh\n"),
        ])),
        # T15c: SkipConfMem + merge-use-vdb handoff
        *(
            _build_pkg(
                t12_pkgdir, helpers, "app-misc", f"torture-confmem-{ver}.0", "0",
                img_with_dirs([("file", "image/etc/cm-handoff.conf", 0o644, f"default-v{ver}\n".encode())]),
            )
            for ver in ("1", "2")
        ),
    ]
    helpers["write_packages_index"](t12_pkgdir, t12_entries)

    # =========================================================================
    # T12: Merged-usr internal collision (/bin/foo -> /usr/bin/foo + /usr/bin/foo)
    # =========================================================================
    t12_ref, t12_nat, t12_cfg = base / "t12_ref", base / "t12_nat", base / "t12_cfg"
    helpers["init_merged_usr_root"](t12_ref)
    helpers["init_merged_usr_root"](t12_nat)
    _write_cfg(t12_cfg, profile_target, repos_txt, base, t12_pkgdir, tmpdir)

    p12a_ref = run_side("ref", "merge", ["=app-misc/torture-musr-coll-1.0"], cfg_dir=t12_cfg, root=t12_ref, check=False)
    p12a_nat = run_side("nat", "merge", ["=app-misc/torture-musr-coll-1.0"], cfg_dir=t12_cfg, root=t12_nat, check=False)
    foo_nat = t12_nat / "usr/bin/musr-foo"
    if p12a_ref.returncode == 0 or p12a_nat.returncode == 0:
        fail("T12a-merged-usr-internal-collision-fresh", f"expected both to abort: ref={p12a_ref.returncode} nat={p12a_nat.returncode}")
    elif foo_nat.is_symlink() or foo_nat.exists():
        fail("T12a-merged-usr-internal-collision-fresh", f"left ELOOP symlink or file behind: {foo_nat}")
    else:
        print("  [OK] T12a-merged-usr-internal-collision-fresh: both aborted without ELOOP self-symlink")

    for side, r in (("ref", t12_ref), ("nat", t12_nat)):
        run_side(side, "merge", ["=app-misc/torture-musr-live-1.0"], cfg_dir=t12_cfg, root=r)
    p12b_ref = run_side("ref", "merge", ["=app-misc/torture-musr-live-2.0"], cfg_dir=t12_cfg, root=t12_ref, check=False)
    p12b_nat = run_side("nat", "merge", ["=app-misc/torture-musr-live-2.0"], cfg_dir=t12_cfg, root=t12_nat, check=False)
    live_nat = t12_nat / "usr/bin/musr-live"
    if p12b_ref.returncode == 0 or p12b_nat.returncode == 0:
        fail("T12b-merged-usr-internal-collision-upgrade", f"expected both to abort upgrade: ref={p12b_ref.returncode} nat={p12b_nat.returncode}")
    elif live_nat.is_symlink() or not live_nat.is_file() or live_nat.read_text() != "intact-v1\n":
        fail("T12b-merged-usr-internal-collision-upgrade", "live v1 binary was corrupted or replaced by ELOOP symlink")
    else:
        check_diff("T12b-merged-usr-internal-collision-upgrade", t12_ref, t12_nat)

    # =========================================================================
    # T13: Directory symlink unmerge protection + UNINSTALL_IGNORE
    # =========================================================================
    t13_ref, t13_nat, t13_cfg = base / "t13_ref", base / "t13_nat", base / "t13_cfg"
    helpers["init_merged_usr_root"](t13_ref)
    helpers["init_merged_usr_root"](t13_nat)
    _write_cfg(
        t13_cfg, profile_target, repos_txt, base, t12_pkgdir, tmpdir,
        extra_conf='UNINSTALL_IGNORE="/lib/modules/* /usr/lib/modules/* /opt/ignored/*"\n',
    )
    for side, r in (("ref", t13_ref), ("nat", t13_nat)):
        run_side(side, "merge", ["=app-misc/torture-dirsym-a-1.0"], cfg_dir=t13_cfg, root=r)
        run_side(side, "merge", ["=app-misc/torture-dirsym-b-1.0"], cfg_dir=t13_cfg, root=r)
    for side, r in (("ref", t13_ref), ("nat", t13_nat)):
        run_side(side, "unmerge", ["=app-misc/torture-dirsym-a-1.0"], cfg_dir=t13_cfg, root=r)
    check_diff("T13a-dir-symlink-foreign-and-uninstall-ignore", t13_ref, t13_nat)
    for rel_must, is_sym, desc in (
        ("opt/shared-foreign", True, "foreign-owned dir symlink"),
        ("opt/real-foreign/b.txt", False, "foreign package file inside target"),
        ("opt/ignored/keep.ko", False, "custom UNINSTALL_IGNORE file"),
        ("usr/lib/modules/6.12/keep.ko", False, "default /lib/modules UNINSTALL_IGNORE file"),
    ):
        p = t13_nat / rel_must
        ok = p.is_symlink() if is_sym else p.is_file()
        if not ok:
            fail("T13a-dir-symlink-foreign-and-uninstall-ignore", f"missing protected {desc}: {rel_must}")
    if (t13_nat / "opt/shared-empty").is_symlink() or (t13_nat / "opt/shared-empty").exists():
        fail("T13a-dir-symlink-foreign-and-uninstall-ignore", "empty unreferenced dir symlink opt/shared-empty was not removed")

    # T13b: Unowned file inside dir-symlink target (bug #326685): Portage unlinks
    # `/opt/shared-unowned` because no surviving package owns files installed via
    # that symlink, while preserving `/opt/real-unowned/manual.txt`.
    for side, r in (("ref", t13_ref), ("nat", t13_nat)):
        run_side(side, "merge", ["=app-misc/torture-dirsym-unowned-1.0"], cfg_dir=t13_cfg, root=r)
        (r / "opt/real-unowned/manual.txt").write_text("user-file\n")
    for side, r in (("ref", t13_ref), ("nat", t13_nat)):
        run_side(side, "unmerge", ["=app-misc/torture-dirsym-unowned-1.0"], cfg_dir=t13_cfg, root=r)
    check_diff("T13b-dir-symlink-unowned-child-unlinked", t13_ref, t13_nat)
    if (t13_nat / "opt/shared-unowned").is_symlink() or (t13_nat / "opt/shared-unowned").exists():
        fail("T13b-dir-symlink-unowned-child-unlinked", "unreferenced dir symlink opt/shared-unowned was not unlinked")
    elif not (t13_nat / "opt/real-unowned/manual.txt").is_file():
        fail("T13b-dir-symlink-unowned-child-unlinked", "unowned child opt/real-unowned/manual.txt was not preserved")

    # =========================================================================
    # T14: Transitive preserved-libs + hardlinked SONAME + env.d LDPATH update before prune
    # =========================================================================
    t14_ref, t14_nat, t14_cfg = base / "t14_ref", base / "t14_nat", base / "t14_cfg"
    helpers["init_merged_usr_root"](t14_ref)
    helpers["init_merged_usr_root"](t14_nat)
    _write_cfg(t14_cfg, profile_target, repos_txt, base, t12_pkgdir, tmpdir)

    # T14a: app -> libtfoo.so.1 (preserved) -> libtbar.so.1 (transitively preserved) -> reclaim both
    for side, r in (("ref", t14_ref), ("nat", t14_nat)):
        run_side(side, "merge", ["=dev-libs/torture-bar-1.0", "=dev-libs/torture-foo-1.0", "=app-misc/torture-tapp-1.0"], cfg_dir=t14_cfg, root=r)
        run_side(side, "merge", ["=dev-libs/torture-foo-2.0"], cfg_dir=t14_cfg, root=r)
        run_side(side, "merge", ["=dev-libs/torture-bar-2.0"], cfg_dir=t14_cfg, root=r)
    check_diff("T14a-transitive-preserved-libs", t14_ref, t14_nat)
    for rel_lib in ("usr/lib64/libtfoo.so.1.0.0", "usr/lib64/libtbar.so.1.0.0"):
        if not (t14_nat / rel_lib).is_file():
            fail("T14a-transitive-preserved-libs", f"transitive preserved lib missing: {rel_lib}")
    for side, r in (("ref", t14_ref), ("nat", t14_nat)):
        run_side(side, "merge", ["=app-misc/torture-tapp-2.0"], cfg_dir=t14_cfg, root=r)
    check_diff("T14a-transitive-preserved-reclaimed", t14_ref, t14_nat)
    for stale in ("usr/lib64/libtfoo.so.1.0.0", "usr/lib64/libtbar.so.1.0.0"):
        if (t14_nat / stale).exists():
            fail("T14a-transitive-preserved-reclaimed", f"stale transitive lib not reclaimed: {stale}")

    # T14b: hardlinked SONAME alias preserved on upgrade & reclaimed on consumer upgrade
    for side, r in (("ref", t14_ref), ("nat", t14_nat)):
        run_side(side, "merge", ["=dev-libs/torture-hlsoname-1.0", "=app-misc/torture-hlapp-1.0"], cfg_dir=t14_cfg, root=r)
        run_side(side, "merge", ["=dev-libs/torture-hlsoname-2.0"], cfg_dir=t14_cfg, root=r)
    check_diff("T14b-hardlinked-soname-preserved", t14_ref, t14_nat)
    if not (t14_nat / "usr/lib64/libthl.so.1").is_file():
        fail("T14b-hardlinked-soname-preserved", "hardlinked SONAME alias libthl.so.1 was not preserved")
    for side, r in (("ref", t14_ref), ("nat", t14_nat)):
        run_side(side, "merge", ["=app-misc/torture-hlapp-2.0"], cfg_dir=t14_cfg, root=r)
    check_diff("T14b-hardlinked-soname-reclaimed", t14_ref, t14_nat)

    # T14c: env.d LDPATH update runs BEFORE preserved-lib prune (gcc upgrade)
    for side, r in (("ref", t14_ref), ("nat", t14_nat)):
        run_side(side, "merge", ["=sys-devel/torture-gcc-1.0", "=app-misc/torture-gccapp-1.0"], cfg_dir=t14_cfg, root=r)
        run_side(side, "merge", ["=sys-devel/torture-gcc-2.0"], cfg_dir=t14_cfg, root=r)
    # Note: Portage `vartree.py:removeFromContents` removes the pruned `obj` from CONTENTS but leaves
    # behind the `dir /usr/lib/gcc/torture/1` entry even after `_remove_preserved_libs` rmdirs it on disk;
    # mortis (`VDB-5`) prunes the deleted empty dir from CONTENTS cleanly. Verify 0 filesystem/registry/
    # ld.so.conf diffs AND exact CONTENTS equality modulo that single stale Portage dir entry.
    t14c_diffs = [
        d for d in helpers["diff_roots"](t14_ref, t14_nat, check_ownership=is_root)
        if d != "VDB sys-devel/torture-gcc-2.0 CONTENTS mismatch"
    ]
    ref_gcc_c = {ln.rsplit(" ", 1)[0] if ln.startswith(("obj ", "sym ")) else ln for ln in (t14_ref / "var/db/pkg/sys-devel/torture-gcc-2.0/CONTENTS").read_text().splitlines()}
    nat_gcc_c = {ln.rsplit(" ", 1)[0] if ln.startswith(("obj ", "sym ")) else ln for ln in (t14_nat / "var/db/pkg/sys-devel/torture-gcc-2.0/CONTENTS").read_text().splitlines()}
    ld_nat = (t14_nat / "etc/ld.so.conf").read_text(errors="replace")
    if t14c_diffs:
        for d in t14c_diffs[:10]:
            fail("T14c-envd-ldpath-update-before-prune", d)
    elif ref_gcc_c - {"dir /usr/lib/gcc/torture/1"} != nat_gcc_c or "dir /usr/lib/gcc/torture/1" in nat_gcc_c:
        fail("T14c-envd-ldpath-update-before-prune", f"unexpected CONTENTS diff: ref-nat={ref_gcc_c - nat_gcc_c} nat-ref={nat_gcc_c - ref_gcc_c}")
    elif "/usr/lib/gcc/torture/2" not in ld_nat or (t14_nat / "usr/lib/gcc/torture/1/libtgcc.so.1").exists():
        fail("T14c-envd-ldpath-update-before-prune", "env.d LDPATH refresh or preserved-lib prune failed")
    else:
        print("  [OK] T14c-envd-ldpath-update-before-prune: 0 FS/registry/ld.so.conf diffs + clean empty-dir CONTENTS prune")

    # =========================================================================
    # T15: Consolidated-only #format=1 VDB, zero-hook suidctl, SkipConfMem merge-use-vdb
    # =========================================================================
    import portage.dbapi.vartree as _vt

    # T15a: Consolidated-only #format=1 VDB (`delete_individual=True`) upgrade & unmerge
    t15_ref, t15_nat, t15_cfg = base / "t15_ref", base / "t15_nat", base / "t15_cfg"
    helpers["init_merged_usr_root"](t15_ref)
    helpers["init_merged_usr_root"](t15_nat)
    _write_cfg(t15_cfg, profile_target, repos_txt, base, t12_pkgdir, tmpdir)
    for side, r in (("ref", t15_ref), ("nat", t15_nat)):
        run_side(side, "merge", ["=app-misc/torture-vdb1-1.0"], cfg_dir=t15_cfg, root=r)
        vdb_v1 = r / "var/db/pkg/app-misc/torture-vdb1-1.0"
        _vt._consolidate_to_metadata_file(str(vdb_v1), delete_individual=True)
        if (vdb_v1 / "SLOT").exists() or not (vdb_v1 / "metadata").is_file():
            fail("T15a-consolidated-vdb-setup", f"{side} delete_individual=True did not remove SLOT / create metadata")
    for side, r in (("ref", t15_ref), ("nat", t15_nat)):
        run_side(side, "merge", ["=app-misc/torture-vdb1-2.0"], cfg_dir=t15_cfg, root=r)
    check_diff("T15a-consolidated-vdb-upgrade", t15_ref, t15_nat)
    for side, r in (("ref", t15_ref), ("nat", t15_nat)):
        vdb_v2 = r / "var/db/pkg/app-misc/torture-vdb1-2.0"
        _vt._consolidate_to_metadata_file(str(vdb_v2), delete_individual=True)
        run_side(side, "unmerge", ["=app-misc/torture-vdb1-2.0"], cfg_dir=t15_cfg, root=r)
    check_diff("T15a-consolidated-vdb-unmerge", t15_ref, t15_nat)
    hook_log_nat = (t15_nat / "usr/share/vdb1-hooks.log").read_text().splitlines() if (t15_nat / "usr/share/vdb1-hooks.log").is_file() else []
    want_hooks = [
        "prerm-torture-vdb1-1.0", "postrm-torture-vdb1-1.0",
        "prerm-torture-vdb1-2.0", "postrm-torture-vdb1-2.0",
    ]
    if hook_log_nat != want_hooks:
        fail("T15a-consolidated-vdb-hooks", f"expected all prerm/postrm hooks from #format=1 DEFINED_PHASES, got {hook_log_nat!r}")
    else:
        print("  [OK] T15a-consolidated-vdb-hooks: prerm/postrm executed for both #format=1 upgrade & unmerge")

    # T15b: FEATURES=suidctl zero-hook SUID stripping (minimal profile WITHOUT profile.bashrc!)
    t15b_prof = base / "t15b_minimal_profile"
    t15b_prof.mkdir(parents=True, exist_ok=True)
    (t15b_prof / "eapi").write_text("8\n")
    (t15b_prof / "make.defaults").write_text('ARCH="amd64"\nACCEPT_KEYWORDS="amd64"\n')
    t15b_ref, t15b_nat = base / "t15b_ref", base / "t15b_nat"
    t15b_cfg_ref, t15b_cfg_nat = base / "t15b_cfg_ref", base / "t15b_cfg_nat"
    helpers["init_merged_usr_root"](t15b_ref)
    helpers["init_merged_usr_root"](t15b_nat)
    for cdir in (t15b_cfg_ref, t15b_cfg_nat):
        _write_cfg(cdir, t15b_prof, repos_txt, base, t12_pkgdir, tmpdir, extra_feats="suidctl")
        (cdir / "etc/portage/suidctl.conf").write_text("/usr/bin/suid-allowed\n")
    run_side("ref", "merge", ["=app-misc/torture-suid-1.0"], cfg_dir=t15b_cfg_ref, root=t15b_ref)
    run_side("nat", "merge", ["=app-misc/torture-suid-1.0"], cfg_dir=t15b_cfg_nat, root=t15b_nat)
    check_diff("T15b-suidctl-zero-hook-parity", t15b_ref, t15b_nat)
    m_allow = stat.S_IMODE((t15b_nat / "usr/bin/suid-allowed").stat().st_mode)
    m_deny = stat.S_IMODE((t15b_nat / "usr/bin/suid-denied").stat().st_mode)
    suid_conf_nat = (t15b_cfg_nat / "etc/portage/suidctl.conf").read_text()
    if m_allow != 0o4755 or m_deny != 0o0755 or "#/usr/bin/suid-denied" not in suid_conf_nat:
        fail("T15b-suidctl-zero-hook-parity", f"modes allow={oct(m_allow)} deny={oct(m_deny)}, conf={suid_conf_nat!r}")

    # T15c: SkipConfMem records source mtime -> Portage FEATURES=merge-use-vdb handoff preserves admin edit
    t15c_ref, t15c_nat, t15c_cfg = base / "t15c_ref", base / "t15c_nat", base / "t15c_cfg"
    helpers["init_merged_usr_root"](t15c_ref)
    helpers["init_merged_usr_root"](t15c_nat)
    _write_cfg(t15c_cfg, profile_target, repos_txt, base, t12_pkgdir, tmpdir, extra_feats="merge-use-vdb")
    for side, r in (("ref", t15c_ref), ("nat", t15c_nat)):
        run_side(side, "merge", ["=app-misc/torture-confmem-1.0"], cfg_dir=t15c_cfg, root=r)
        (r / "etc/cm-handoff.conf").write_text("admin-edited\n")
        # Re-merge v1.0: triggers SkipConfMem; VDB CONTENTS must keep source mtime (1700000000), NOT admin mtime!
        run_side(side, "merge", ["=app-misc/torture-confmem-1.0"], cfg_dir=t15c_cfg, root=r)
    vdb_cm_line = [
        ln for ln in (t15c_nat / "var/db/pkg/app-misc/torture-confmem-1.0/CONTENTS").read_text().splitlines()
        if "/etc/cm-handoff.conf " in ln
    ]
    if not vdb_cm_line or not vdb_cm_line[0].endswith(" 1700000000"):
        fail("T15c-skipconfmem-vdb-mtime", f"expected source mtime 1700000000 after SkipConfMem, got {vdb_cm_line!r}")
    # Hand off BOTH roots to real Portage (`emerge -1K` or `--merge=portage`) with FEATURES=merge-use-vdb!
    for r in (t15c_ref, t15c_nat):
        run_side("ref", "merge", ["=app-misc/torture-confmem-2.0"], cfg_dir=t15c_cfg, root=r)
    check_diff("T15c-skipconfmem-merge-use-vdb-handoff", t15c_ref, t15c_nat)
    if (t15c_nat / "etc/cm-handoff.conf").read_text() != "admin-edited\n" or not (t15c_nat / "etc/._cfg0000_cm-handoff.conf").is_file():
        fail("T15c-skipconfmem-merge-use-vdb-handoff", "Portage merge-use-vdb clobbered admin-edited config after mortis SkipConfMem")

    # =========================================================================
    # T16: Real Gentoo Prefix (ROOT + EPREFIX=/opt/gentoo) + cross-process fcntl.lockf contention
    # =========================================================================
    eprefix = "/opt/gentoo"
    pfx_rel = eprefix.lstrip("/")
    t16_ref, t16_nat, t16_pkgdir, t16_cfg = base / "t16_ref", base / "t16_nat", base / "t16_pkgdir", base / "t16_cfg"
    t16_pkgdir.mkdir(parents=True, exist_ok=True)
    for r in (t16_ref, t16_nat):
        eroot = r / pfx_rel
        helpers["init_merged_usr_root"](eroot)
        (eroot / "etc/env.d/00basic").write_text(f'LDPATH="{eprefix}/usr/lib64:{eprefix}/usr/lib"\nINFOPATH="{eprefix}/usr/share/info"\n')
        (eroot / "etc/ld.so.conf").write_text(f"{eprefix}/usr/lib64\n{eprefix}/usr/lib\n")
        (eroot / "var/log").mkdir(parents=True, exist_ok=True)
        gdir = eroot / "usr/share/portage/config"
        gdir.mkdir(parents=True, exist_ok=True)
        if not (gdir / "make.globals").exists():
            os.symlink("/usr/share/portage/config/make.globals", gdir / "make.globals")
    _write_cfg(t16_cfg, profile_target, repos_txt, base, t16_pkgdir, tmpdir)
    t16_gcfg = t16_cfg / "usr/share/portage/config"
    t16_gcfg.mkdir(parents=True, exist_ok=True)
    if not (t16_gcfg / "make.globals").exists():
        os.symlink("/usr/share/portage/config/make.globals", t16_gcfg / "make.globals")
    if Path("/usr/share/portage/config/sets").is_dir() and not (t16_gcfg / "sets").exists():
        os.symlink("/usr/share/portage/config/sets", t16_gcfg / "sets")

    t16_entries = [
        *(
            _build_pkg(
                t16_pkgdir, helpers, "app-misc", f"torture-pfx-cfg-{ver}.0", "0",
                img_with_dirs([("file", f"image/{pfx_rel}/etc/pfx.conf", 0o644, f"pfx-v{ver}\n".encode())]),
                eprefix=eprefix,
            )
            for ver in ("1", "2")
        ),
        make_so_pkg(t16_pkgdir, "dev-libs", "torture-pfx-lib-1.0", "0/1", f"{eprefix}/usr/lib64", "libtpfx.so.1", elf64(True, soname="libtpfx.so.1"), eprefix=eprefix),
        make_so_pkg(t16_pkgdir, "dev-libs", "torture-pfx-lib-2.0", "0/2", f"{eprefix}/usr/lib64", "libtpfx.so.2", elf64(True, soname="libtpfx.so.2"), eprefix=eprefix),
        make_app_pkg(t16_pkgdir, "torture-pfx-app-1.0", f"{eprefix}/usr/bin/pfxapp", elf64(False, needed="libtpfx.so.1"), "libtpfx.so.1", eprefix=eprefix),
        _build_pkg(
            t16_pkgdir, helpers, "sys-kernel", "torture-pfx-mod-1.0", "0",
            img_with_dirs([("file", f"image/{pfx_rel}/lib/modules/6.12/extra/pfxmod.ko", 0o644, b"kmod\n")]),
            eprefix=eprefix, repo="torture-ov",
        ),
    ]
    helpers["write_packages_index"](t16_pkgdir, t16_entries)
    t16_env = {"EPREFIX": eprefix}

    # T16a: Prefix CONFIG_PROTECT
    for side, r in (("ref", t16_ref), ("nat", t16_nat)):
        run_side(side, "merge", ["=app-misc/torture-pfx-cfg-1.0"], cfg_dir=t16_cfg, root=r, extra_env=t16_env, force_portage_backend=(side == "ref"))
        (r / pfx_rel / "etc/pfx.conf").write_text("pfx-admin\n")
        run_side(side, "merge", ["=app-misc/torture-pfx-cfg-2.0"], cfg_dir=t16_cfg, root=r, extra_env=t16_env, force_portage_backend=(side == "ref"))
    check_diff("T16a-prefix-config-protect", t16_ref, t16_nat, eprefix=eprefix)
    if (t16_nat / pfx_rel / "etc/pfx.conf").read_text() != "pfx-admin\n" or not (t16_nat / pfx_rel / "etc/._cfg0000_pfx.conf").is_file():
        fail("T16a-prefix-config-protect", "Prefix CONFIG_PROTECT failed to protect /opt/gentoo/etc/pfx.conf")

    # T16b: Prefix preserved-libs
    for side, r in (("ref", t16_ref), ("nat", t16_nat)):
        run_side(side, "merge", ["=dev-libs/torture-pfx-lib-1.0", "=app-misc/torture-pfx-app-1.0", "=sys-kernel/torture-pfx-mod-1.0"], cfg_dir=t16_cfg, root=r, extra_env=t16_env, force_portage_backend=(side == "ref"))
        run_side(side, "merge", ["=dev-libs/torture-pfx-lib-2.0"], cfg_dir=t16_cfg, root=r, extra_env=t16_env, force_portage_backend=(side == "ref"))
    check_diff("T16b-prefix-preserved-libs", t16_ref, t16_nat, eprefix=eprefix)
    if not (t16_nat / pfx_rel / "usr/lib64/libtpfx.so.1.0.0").is_file():
        fail("T16b-prefix-preserved-libs", "Prefix preserved lib libtpfx.so.1.0.0 missing")

    # T16c: Prefix `mortis belongs` (exercises EROOT-relative, EPREFIX-prefixed, and full host path)
    t16_eroot = t16_nat / pfx_rel
    for q_label, q_path in (
        ("eroot-rel", "/usr/bin/pfxapp"),
        ("eprefix-abs", f"{eprefix}/usr/bin/pfxapp"),
        ("full-live", str(t16_eroot / "usr/bin/pfxapp")),
    ):
        p_bel = run_cmd(
            [str(mortis_bin), "belongs", "--config-root", str(t16_cfg), "--root", str(t16_nat), "--json", q_path],
            env=make_env(t16_cfg, t16_nat, t16_env), check=False,
        )
        owners = []
        if p_bel.returncode == 0 and p_bel.stdout.strip().startswith("{"):
            data = json.loads(p_bel.stdout)
            for q in data.get("queries", []):
                owners.extend(m.get("cpv") for m in q.get("matches", []))
        if "app-misc/torture-pfx-app-1.0" not in owners:
            fail(f"T16c-prefix-belongs-{q_label}", f"expected app-misc/torture-pfx-app-1.0 for {q_path!r}, rc={p_bel.returncode} owners={owners}")
        else:
            print(f"  [OK] T16c-prefix-belongs-{q_label}: matched app-misc/torture-pfx-app-1.0")

    # T16d: Prefix `@module-rebuild` (differential against real Portage OwnerSet)
    p_mod = run_cmd(
        [str(mortis_bin), "resolve", "--ignore-default-opts", "--config-root", str(t16_cfg), "--root", str(t16_nat), "--json", "@module-rebuild"],
        env=make_env(t16_cfg, t16_nat, t16_env), check=False,
    )
    mod_cpvs = [a["cpv"] for a in json.loads(p_mod.stdout).get("actions", [])] if p_mod.returncode == 0 and p_mod.stdout.strip().startswith("{") else []
    if "sys-kernel/torture-pfx-mod-1.0" not in mod_cpvs:
        fail("T16d-prefix-module-rebuild", f"expected sys-kernel/torture-pfx-mod-1.0 in @module-rebuild, rc={p_mod.returncode} actions={mod_cpvs}")
    else:
        print("  [OK] T16d-prefix-module-rebuild: resolved sys-kernel/torture-pfx-mod-1.0 under EPREFIX=/opt/gentoo")

    # T16e: Cross-process Portage `portage.locks.lockfile` (`fcntl.lockf`, direct lock) contention
    t16_log_dir = t16_eroot / "var/log"
    t16_elog = t16_log_dir / "emerge.log"
    t16_elog.touch()
    t16_lock_env = {**t16_env, "EMERGE_LOG_DIR": str(t16_log_dir)}
    lock_cases = (
        ("confmem", t16_eroot / "var/lib/portage/config", "=app-misc/torture-pfx-cfg-2.0"),
        ("preserved_libs_registry", t16_eroot / "var/lib/portage/preserved_libs_registry", "=app-misc/torture-pfx-app-1.0"),
        ("emerge.log", t16_elog, "=app-misc/torture-pfx-app-1.0"),
    )
    for lname, target, atom in lock_cases:
        hold_secs = 1.40
        proc, ready, rel = _hold_portage_lock_subprocess(target, hold_secs)
        t0 = time.monotonic()
        try:
            run_side("nat", "merge", [atom], cfg_dir=t16_cfg, root=t16_nat, extra_env=t16_lock_env)
            done_ts = time.monotonic()
            elapsed = done_ts - t0
        finally:
            proc.wait(timeout=5)
            rel_ts = float(rel.read_text().strip()) if rel.is_file() else 0.0
            ready.unlink(missing_ok=True)
            rel.unlink(missing_ok=True)
        sidecar = target.with_name(f".{target.name}.portage_lockfile")
        if done_ts < rel_ts or sidecar.exists():
            fail(
                f"T16e-lock-contention-{lname}",
                f"mortis finished {rel_ts - done_ts:.3f}s BEFORE Portage released direct fcntl.lockf({target.name}) "
                f"(elapsed={elapsed:.3f}s, sidecar={sidecar.exists()})",
            )
        else:
            print(f"  [OK] T16e-lock-contention-{lname}: mortis waited {elapsed:.2f}s past Portage direct fcntl.lockf({target.name}) release")

    return failures
