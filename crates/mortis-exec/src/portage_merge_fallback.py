"""Cold-path Portage serialized merge fallback helper for mortis-exec.

Appended to `merge_common.py` by `portage_merge_worker.rs`. Spawned strictly
for explicit `--merge=portage` waves, legacy `.tbz2`/xpak binpkgs, unsupported
GPKG inner compression, or `FEATURES=unmerge-backup` / `downgrade-backup`
delegation. Native `--merge=native` waves spawn the slim `merge_helper.py`
bridge instead.
"""

_O_PATH = getattr(os, "O_PATH", 0)
_bintree_populated = False


def _on_portage_reset():
    global _bintree_populated
    _bintree_populated = False


def _open_dir_writable_at(parent_fd, name):
    try:
        dfd = _open_dir_nofollow(name, dir_fd=parent_fd)
    except PermissionError:
        if not _O_PATH:
            raise
        opath = os.open(
            name,
            _O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC,
            dir_fd=parent_fd,
        )
        try:
            st = os.fstat(opath)
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, "refusing non-directory", name)
            proc_fd = f"/proc/self/fd/{opath}"
            os.chmod(proc_fd, stat.S_IMODE(st.st_mode) | 0o700)
            dfd = os.open(proc_fd, os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
        finally:
            os.close(opath)
    try:
        st = os.fstat(dfd)
        if (st.st_mode & 0o700) != 0o700:
            try:
                os.fchmod(dfd, stat.S_IMODE(st.st_mode) | 0o700)
            except OSError:
                pass
    except OSError:
        os.close(dfd)
        raise
    return dfd


def _ensure_parent_writable_fd(parent_fd):
    try:
        st = os.fstat(parent_fd)
        os.fchmod(parent_fd, stat.S_IMODE(st.st_mode) | 0o700)
    except OSError:
        pass


def _remove_entry_at_nofollow(parent_fd, name):
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(name, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        except PermissionError:
            _ensure_parent_writable_fd(parent_fd)
            try:
                os.unlink(name, dir_fd=parent_fd)
            except FileNotFoundError:
                return
        return

    dfd = _open_dir_writable_at(parent_fd, name)
    try:
        with os.scandir(dfd) as it:
            child_names = [entry.name for entry in it]
        for child in child_names:
            _remove_entry_at_nofollow(dfd, child)
    finally:
        os.close(dfd)

    try:
        os.rmdir(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    except PermissionError:
        _ensure_parent_writable_fd(parent_fd)
        try:
            os.rmdir(name, dir_fd=parent_fd)
        except FileNotFoundError:
            return


def _rmtree_force(path, ignore_errors=False):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        if ignore_errors:
            return
        raise
    if stat.S_ISLNK(st.st_mode):
        if not ignore_errors:
            raise OSError(errno.ELOOP, "refusing to remove symlink directory", path)
        return
    if not stat.S_ISDIR(st.st_mode):
        return

    norm = os.path.normpath(path)
    parent, leaf = os.path.split(norm)
    if not leaf or leaf in (".", ".."):
        if not ignore_errors:
            raise OSError(errno.EINVAL, "refusing root or relative directory", path)
        return
    parent_fd = None
    try:
        parent_fd = os.open(
            parent or ".", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC
        )
        _remove_entry_at_nofollow(parent_fd, leaf)
    except OSError:
        if not ignore_errors:
            raise
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def _write_file_nofollow(dir_fd, name, data, create_only=False):
    """Writes `data` into `name` inside `dir_fd` without following symlinks,
    blocking on FIFOs, or truncating non-regular/hardlinked files (`SEC-2`).
    """
    payload = data.encode("utf-8") if isinstance(data, str) else data
    base_flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC
    if create_only:
        try:
            fd = os.open(name, base_flags | os.O_EXCL, 0o644, dir_fd=dir_fd)
        except FileExistsError:
            st = os.lstat(name, dir_fd=dir_fd)
            if not stat.S_ISREG(st.st_mode):
                err = errno.ELOOP if stat.S_ISLNK(st.st_mode) else errno.EPERM
                raise OSError(err, f"refusing non-regular file: {name}")
            return
    else:
        fd = os.open(name, base_flags, 0o644, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError(
                    errno.EPERM,
                    f"refusing non-regular or hardlinked file: {name}",
                )
            os.ftruncate(fd, 0)
        except BaseException:
            os.close(fd)
            raise
    with os.fdopen(fd, "wb") as fp:
        fp.write(payload)


def _make_blockers_finder(portage, settings, trees, vardb, raw_blockers):
    """Builds the `blockers=` callable expected by `portage.merge` /
    `MergeProcess`, returning installed `Package` objects (`MERGE-7`).
    """
    if not raw_blockers:
        return None
    cpvs = [str(item).strip() for item in raw_blockers if str(item).strip()]
    if not cpvs:
        return None

    def _find_blockers():
        _clear_vardb_cache(vardb)
        found = []
        for b_cpv in cpvs:
            if not vardb.cpv_exists(b_cpv):
                continue
            try:
                (b_slot,) = vardb.aux_get(b_cpv, ["SLOT"])
            except Exception:
                b_slot = "0"
            b_meta = _normalize_metadata(
                portage, b_cpv, {"SLOT": (b_slot or "0").strip() or "0"}
            )
            found.append(
                _make_pkg(portage, settings, trees, vardb, b_cpv, b_meta, "installed")
            )
        return found

    return _find_blockers


def _set_replacing_versions(portage, settings, vardb, cpv_str, slot):
    from portage.eapi import eapi_exports_replace_vars

    settings.pop("REPLACED_BY_VERSION", None)
    eapi = settings.get("EAPI", "0")
    if not eapi_exports_replace_vars(eapi):
        settings.pop("REPLACING_VERSIONS", None)
        return
    cat, pf = portage.catsplit(cpv_str)
    ps = portage.catpkgsplit(cpv_str)
    cp = f"{ps[0]}/{ps[1]}" if ps else f"{cat}/{pf}"
    matches = list(vardb.match(f"={cpv_str}"))
    if slot:
        base_slot = str(slot).split("/", 1)[0].strip()
        if base_slot:
            matches.extend(vardb.match(f"{cp}:{base_slot}"))
    settings["REPLACING_VERSIONS"] = " ".join(
        sorted({portage.versions.cpv_getversion(x) for x in matches})
    )
    settings.backup_changes("REPLACING_VERSIONS")


def _cmd_merge_ebuild(portage, req):
    from _emerge.Package import Package

    cpv_in = req["cpv"]
    ebuild_in = req["ebuild_path"]
    if not os.path.isfile(ebuild_in):
        return False, [], f"ebuild does not exist: {ebuild_in}"

    ebuild, ebuild_portdir = _ensure_repo_in_portdb(portage, ebuild_in)
    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    portdb = trees["porttree"].dbapi
    vartree = trees["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    myrepo = portdb.getRepositoryName(ebuild_portdir)

    settings = portage.config(clone=portdb.doebuild_settings)
    metadata = dict(
        zip(
            Package.metadata_keys,
            portdb.aux_get(cpv_in, Package.metadata_keys, myrepo=myrepo),
        )
    )
    settings.setcpv(
        _make_pkg(portage, settings, trees, portdb, cpv_in, metadata, "ebuild")
    )
    try:
        portage.doebuild_environment(ebuild, "setup", settings=settings, db=portdb)
        _setup_posixish_locale(portage, settings)

        req_build = req.get("build_dir")
        build_dir = (
            req_build
            if (req_build and os.path.isdir(req_build))
            else settings["PORTAGE_BUILDDIR"]
        )
        req_image = req.get("image_dir")
        pkgloc = req_image if (req_image and os.path.isdir(req_image)) else settings["D"]
        infloc = os.path.join(build_dir, "build-info")
        if not os.path.isdir(pkgloc):
            return False, [], f"staged image dir missing: {pkgloc}"
        if not os.path.isdir(infloc):
            return False, [], f"staged build-info dir missing: {infloc}"

        cat, pf = portage.catsplit(cpv_in)
        norm_default_bdir = os.path.normpath(settings["PORTAGE_BUILDDIR"])
        norm_build_dir = os.path.normpath(build_dir)
        if norm_build_dir != norm_default_bdir:
            expected_tail = os.path.join("portage", cat, pf)
            if norm_build_dir.endswith(os.sep + expected_tail):
                derived_tmpdir = (
                    norm_build_dir[: -(len(expected_tail) + 1)] or os.sep
                )
                settings["PORTAGE_TMPDIR"] = derived_tmpdir
                settings.backup_changes("PORTAGE_TMPDIR")
                portage.doebuild_environment(
                    ebuild, "setup", settings=settings, db=portdb
                )
                _setup_posixish_locale(portage, settings)
            else:
                portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
                settings["PORTAGE_BUILDDIR"] = norm_build_dir
                settings["T"] = os.path.join(norm_build_dir, "temp")
                settings["HOME"] = os.path.join(norm_build_dir, "homedir")
                settings["WORKDIR"] = os.path.join(norm_build_dir, "work")
                settings["SANDBOX_LOG"] = os.path.join(settings["T"], "sandbox.log")
                settings["FILESDIR"] = os.path.join(norm_build_dir, "files")
            settings["D"] = pkgloc.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = (
                os.path.join(pkgloc, eprefix).rstrip(os.sep) + os.sep
                if eprefix
                else settings["D"]
            )
            portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
        elif os.path.normpath(pkgloc) != os.path.normpath(settings["D"]):
            settings["D"] = pkgloc.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = (
                os.path.join(pkgloc, eprefix).rstrip(os.sep) + os.sep
                if eprefix
                else settings["D"]
            )

        if req.get("log_path"):
            settings["PORTAGE_LOG_FILE"] = req["log_path"]
        settings.configdict["pkg"]["EMERGE_FROM"] = "ebuild"
        settings.configdict["pkg"]["MERGE_TYPE"] = "source"
        _set_replacing_versions(portage, settings, vartree.dbapi, cpv_in, req.get("slot"))

        ldpath_mtimes = {}
        blockers_finder = _make_blockers_finder(
            portage, settings, trees, vartree.dbapi, req.get("soft_blockers")
        )
        ret = portage.merge(
            cat,
            pf,
            pkgloc,
            infloc,
            settings=settings,
            myebuild=ebuild,
            mytree="porttree",
            mydbapi=portdb,
            vartree=vartree,
            prev_mtimes=ldpath_mtimes,
            blockers=blockers_finder,
        )
        notices = []
        if ret in (os.EX_OK, portage.const.RETURNCODE_POSTINST_FAILURE):
            import portage.elog

            portage.elog.elog_process(cpv_in, settings)
        if ret == portage.const.RETURNCODE_POSTINST_FAILURE:
            notices.append(f"pkg_postinst reported non-zero status for {cpv_in}")
            return True, notices, None
        if ret != os.EX_OK:
            return False, notices, f"portage.merge returned exit code {ret}"
        if (
            "noclean" not in settings.features
            and not os.path.islink(build_dir)
            and os.path.isdir(build_dir)
        ):
            portage.doebuild(
                ebuild,
                "clean",
                settings=settings,
                tree="porttree",
                vartree=vartree,
            )
            if (
                "keepwork" not in settings.features
                and "keeptemp" not in settings.features
                and not os.path.islink(build_dir)
                and os.path.isdir(build_dir)
            ):
                _rmtree_force(build_dir, ignore_errors=True)
        return True, notices, None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _require_binpkg_signature(settings, gpkg_args):
    """Portage gpkg signature precedence:
    binpkg-request-signature > binpkg-ignore-signature > verify-signature.
    """
    if "binpkg-request-signature" in settings.features:
        return True
    if "binpkg-ignore-signature" in settings.features:
        return False
    return gpkg_args.get("verify_signature") is True


def _resolve_gpkg_verify_signature(req, bintree, cpv_in):
    if req.get("verify_signature") is not None:
        return {"verify_signature": bool(req["verify_signature"])}
    try:
        repoconfig = bintree.get_local_repo(cpv_in)
        if repoconfig is not None and repoconfig.verify_signature is not None:
            return {"verify_signature": repoconfig.verify_signature}
    except Exception:
        pass
    return {}


def _read_binpkg_metadata(portage, settings, cpv_in, pkg_path, fmt):
    """Reads binary package metadata solely to populate `settings.setcpv(...)`.

    GPKG OpenPGP signature enforcement is deferred until after `setcpv()` so
    per-package `/etc/portage/package.env` `FEATURES` overrides apply (`M-13`).
    """
    from _emerge.Package import Package

    raw = {}
    if fmt == "gpkg":
        meta_settings = portage.config(clone=settings)
        meta_settings.features.discard("binpkg-request-signature")
        meta_settings.features.add("binpkg-ignore-signature")
        meta_bytes = portage.gpkg.gpkg(
            meta_settings, cpv_in, pkg_path, verify_signature=False
        ).unpack_metadata()
        for k, v in meta_bytes.items():
            if isinstance(v, bytes):
                raw[k] = v.decode("utf-8", errors="replace").strip()
            else:
                raw[k] = str(v).strip()
    elif fmt == "xpak":
        tbz = portage.xpak.tbz2(pkg_path)
        for k in Package.metadata_keys:
            val = tbz.getfile(k)
            if val is not None:
                raw[k] = (
                    val.decode("utf-8", errors="replace").strip()
                    if isinstance(val, bytes)
                    else str(val).strip()
                )
    return _normalize_metadata(portage, cpv_in, raw)


def _cmd_merge_binpkg(portage, req):
    global _bintree_populated
    from portage.binpkg import get_binpkg_format
    from portage.util._async.SchedulerInterface import SchedulerInterface
    from portage.util._eventloop.global_event_loop import global_event_loop
    from _emerge.BinpkgEnvExtractor import BinpkgEnvExtractor
    from _emerge.BinpkgExtractorAsync import BinpkgExtractorAsync
    from _emerge.EbuildBuildDir import EbuildBuildDir
    from _emerge.EbuildPhase import EbuildPhase

    cpv_in = req["cpv"]
    pkg_path = req["pkg_path"]
    if not os.path.isfile(pkg_path):
        return False, [], f"binpkg file does not exist: {pkg_path}"

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    bintree = trees["bintree"]
    vartree = trees["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    settings = portage.config(clone=portage.settings)

    fmt = get_binpkg_format(pkg_path)
    if fmt not in ("gpkg", "xpak"):
        return False, [], f"unsupported binary package format: {fmt}"

    gpkg_args = _resolve_gpkg_verify_signature(req, bintree, cpv_in)
    metadata = _read_binpkg_metadata(portage, settings, cpv_in, pkg_path, fmt)
    settings.setcpv(
        _make_pkg(portage, settings, trees, bintree.dbapi, cpv_in, metadata, "binary")
    )

    if fmt == "xpak" and _require_binpkg_signature(settings, gpkg_args):
        return (
            False,
            [],
            f"legacy xpak/tbz2 binary package cannot be verified under signature enforcement: {pkg_path}",
        )

    cat, pf = portage.catsplit(cpv_in)
    dir_path = os.path.join(
        os.path.realpath(settings["PORTAGE_TMPDIR"]), "portage", cat, pf
    )
    image_dir = os.path.join(dir_path, "image")
    infloc = os.path.join(dir_path, "build-info")
    ebuild_path = os.path.join(infloc, f"{pf}.ebuild")

    settings["EBUILD"] = ebuild_path
    settings["PORTAGE_BINPKG_FILE"] = pkg_path
    settings.configdict["pkg"]["EMERGE_FROM"] = "binary"
    settings.configdict["pkg"]["MERGE_TYPE"] = "binary"
    portage.doebuild_environment(
        ebuild_path, "setup", settings=settings, db=bintree.dbapi
    )

    loop = global_event_loop()
    _setup_posixish_locale(portage, settings, loop=loop)
    scheduler = SchedulerInterface(loop)
    build_dir = EbuildBuildDir(scheduler=scheduler, settings=settings)
    loop.run_until_complete(build_dir.async_lock())
    try:
        if os.path.lexists(dir_path):
            _rmtree_force(dir_path)
        for d in (dir_path, image_dir, infloc):
            portage.util.ensure_dirs(
                d,
                uid=portage.data.portage_uid,
                gid=portage.data.portage_gid,
                mode=0o755,
            )
        portage.prepare_build_dirs(settings["ROOT"], settings, 1)

        if fmt == "gpkg":
            g = portage.gpkg.gpkg(settings, cpv_in, pkg_path, **gpkg_args)
            g.unpack_metadata(infloc)
        else:
            portage.xpak.tbz2(pkg_path).unpackinfo(infloc)

        # Register in PKGDIR/Packages only after signature & metadata checks pass.
        pkgdir_real = os.path.realpath(settings["PKGDIR"])
        pkg_real = os.path.realpath(pkg_path)
        if pkg_real.startswith(pkgdir_real + os.sep):
            try:
                if not _bintree_populated:
                    bintree.populate()
                    _bintree_populated = True
                bintree.inject(
                    cpv_in,
                    current_pkg_path=pkg_path,
                    allocated_pkg_path=pkg_path,
                )
            except Exception:
                pass

        md5sum = portage.checksum.perform_md5(pkg_path)
        defined_phases = set(str(metadata.get("DEFINED_PHASES", "")).split())
        dir_fd = _open_dir_nofollow(dir_path)
        try:
            infloc_fd = _open_dir_nofollow("build-info", dir_fd=dir_fd)
            try:
                for key, val in (("CATEGORY", cat), ("PF", pf)):
                    _write_file_nofollow(infloc_fd, key, f"{val}\n", create_only=True)
                if req.get("build_id") is not None:
                    _write_file_nofollow(
                        infloc_fd, "BUILD_ID", f"{req['build_id']}\n", create_only=True
                    )
                _write_file_nofollow(
                    infloc_fd, "BINPKGMD5", f"{md5sum}\n", create_only=False
                )
                try:
                    dp_bytes = _read_file_nofollow_capped(infloc_fd, "DEFINED_PHASES")
                    defined_phases.update(
                        dp_bytes.decode("utf-8", errors="replace").split()
                    )
                except (OSError, ValueError):
                    pass
            finally:
                os.close(infloc_fd)
        finally:
            os.close(dir_fd)

        _set_replacing_versions(
            portage, settings, vartree.dbapi, cpv_in, req.get("slot")
        )

        env_ext = BinpkgEnvExtractor(
            background=False, scheduler=scheduler, settings=settings
        )
        env_ext.start()
        if env_ext.wait() != os.EX_OK:
            return False, [], f"failed to extract environment for {cpv_in}"

        if "pretend" in defined_phases:
            pretend = EbuildPhase(
                background=False,
                phase="pretend",
                scheduler=scheduler,
                settings=settings,
            )
            pretend.start()
            if pretend.wait() != os.EX_OK:
                return False, [], f"pkg_pretend failed for binary {cpv_in}"

        setup = EbuildPhase(
            background=False, phase="setup", scheduler=scheduler, settings=settings
        )
        setup.start()
        if setup.wait() != os.EX_OK:
            return False, [], f"pkg_setup failed for binary {cpv_in}"

        if fmt == "gpkg":
            g.decompress(image_dir)
        else:
            extractor = BinpkgExtractorAsync(
                background=False,
                env=settings.environ(),
                features=settings.features,
                image_dir=image_dir,
                pkg=cpv_in,
                pkg_path=pkg_path,
                scheduler=scheduler,
            )
            extractor.start()
            if extractor.wait() != os.EX_OK:
                return False, [], f"failed to extract xpak archive: {pkg_path}"

        if (
            "binpkg-docompress" not in settings.features
            or "binpkg-dostrip" not in settings.features
        ):
            portage.doebuild_environment(
                ebuild_path, "instprep", settings=settings, db=bintree.dbapi
            )
            _setup_posixish_locale(portage, settings, loop=loop)
            instprep = EbuildPhase(
                background=False,
                phase="instprep",
                scheduler=scheduler,
                settings=settings,
            )
            instprep.start()
            if instprep.wait() != os.EX_OK:
                return False, [], f"instprep failed for binary {cpv_in}"

        ldpath_mtimes = {}
        blockers_finder = _make_blockers_finder(
            portage, settings, trees, vartree.dbapi, req.get("soft_blockers")
        )
        ret = portage.merge(
            cat,
            pf,
            image_dir,
            infloc,
            settings=settings,
            myebuild=ebuild_path,
            mytree="bintree",
            mydbapi=bintree.dbapi,
            vartree=vartree,
            prev_mtimes=ldpath_mtimes,
            blockers=blockers_finder,
            scheduler=scheduler,
        )
        notices = []
        if ret in (os.EX_OK, portage.const.RETURNCODE_POSTINST_FAILURE):
            import portage.elog

            portage.elog.elog_process(cpv_in, settings)
        if ret == portage.const.RETURNCODE_POSTINST_FAILURE:
            notices.append(f"pkg_postinst reported non-zero status for {cpv_in}")
            return True, notices, None
        if ret != os.EX_OK:
            return False, notices, f"portage.merge(bintree) returned {ret}"
        if "noclean" not in settings.features and os.path.isdir(dir_path):
            _rmtree_force(dir_path, ignore_errors=True)
        return True, notices, None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        try:
            loop.run_until_complete(build_dir.async_unlock())
        except Exception:
            pass
        settings.reset()


def _cmd_unmerge(portage, req):
    cpv_in = req["cpv"]
    eroot = portage.settings["EROOT"]
    vartree = portage.db[eroot]["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    settings = portage.config(clone=portage.settings)
    cat, pf = portage.catsplit(cpv_in)
    try:
        try:
            (vdb_eapi,) = vartree.dbapi.aux_get(cpv_in, ["EAPI"])
            if vdb_eapi:
                settings["EAPI"] = vdb_eapi
        except Exception:
            pass
        settings.pop("REPLACING_VERSIONS", None)
        settings["REPLACED_BY_VERSION"] = str(req.get("replaced_by_version") or "")
        settings.backup_changes("REPLACED_BY_VERSION")
        _setup_posixish_locale(portage, settings)
        ret = portage.unmerge(cat, pf, settings=settings, vartree=vartree)
        if ret != os.EX_OK:
            return False, [], f"portage.unmerge returned exit code {ret}"
        return True, [], None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _cmd_finalize_wave(portage, req):
    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    notices = []

    portage.env_update(
        makelinks=1,
        target_root=settings["ROOT"],
        env=settings,
        vardbapi=vardb,
    )
    _reload_portage_settings(portage)
    settings = portage.config(clone=portage.settings)

    elogs = _drain_elogs(portage)
    config_protect = settings.get("CONFIG_PROTECT", "").split()
    config_protect_mask = settings.get("CONFIG_PROTECT_MASK", "").split()
    return True, notices, None, {
        "elogs": elogs,
        "config_protect": config_protect,
        "config_protect_mask": config_protect_mask,
        "eroot": settings["EROOT"],
        "noinfo": "noinfo" in settings.features,
        "infopath": settings.get("INFOPATH", ""),
        "infodir": settings.get("INFODIR", ""),
    }


_HANDLERS = {
    "merge-ebuild": _cmd_merge_ebuild,
    "merge-binpkg": _cmd_merge_binpkg,
    "unmerge": _cmd_unmerge,
    "finalize-wave": _cmd_finalize_wave,
}


if __name__ == "__main__":
    sys.exit(main())
