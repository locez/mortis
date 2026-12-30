"""Audited live Portage serialized merge helper for mortis-exec.

Protocol:
  Single-shot:
    python3 -c <script> <merge-ebuild|merge-binpkg|unmerge|finalize-wave>
    stdin:  JSON object with command parameters
    stdout: single JSON object {"ok": bool, "notices": [str], "error": str?,
            "elogs": [...]?, "config_protect": [...]?,
            "config_protect_mask": [...]?, "eroot": str?, "noinfo": bool?,
            "infopath": str?, "infodir": str?}

  Persistent daemon (warm portage import + db + bintree across an entire wave):
    python3 -c <script> daemon
    stdin:  newline-delimited JSON objects {"cmd": "...", ...} ("quit" exits 0)
    stdout: one JSON line per request with the same JSON object shape above.

All Portage console chatter is redirected to stderr and fd 0 is redirected to
/dev/null before importing portage so child processes never inherit live
JSON-RPC pipes and stdout remains strictly machine-readable JSON.
"""

import bz2
import errno
import json
import os
import signal
import stat
import sys
import tempfile

_MAX_ENV_BYTES = 64 * 1024 * 1024
_MAX_META_BYTES = 4 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_PATH = getattr(os, "O_PATH", 0)

_bintree_populated = False
_INITIAL_PORTDIR_OVERLAY = os.environ.get("PORTDIR_OVERLAY")


def _restore_initial_portdir_overlay():
    if _INITIAL_PORTDIR_OVERLAY is None:
        os.environ.pop("PORTDIR_OVERLAY", None)
    else:
        os.environ["PORTDIR_OVERLAY"] = _INITIAL_PORTDIR_OVERLAY


def _sanitize_sysroot():
    if os.path.normpath(os.environ.get("ROOT") or "/") == "/":
        os.environ["SYSROOT"] = "/"


def _reload_portage_settings(portage):
    settings = portage.settings
    was_locked = bool(getattr(settings, "locked", 0))
    if was_locked:
        settings.unlock()
    try:
        settings.reload()
        settings.regenerate()
    finally:
        if was_locked:
            settings.lock()


def _clear_vardb_cache(vardb):
    if vardb is not None and hasattr(vardb, "_clear_cache"):
        vardb._clear_cache()


def _drain_orphaned_elogs(portage, key):
    try:
        import portage.elog.messages as elog_messages

        elog_messages.collect_messages(key=key)
    except Exception:
        pass


def _setup_io():
    """Isolate RPC stdin/stdout before importing portage so child processes
    never inherit the live JSON-RPC pipes (fd 0 -> /dev/null, fd 1 -> stderr).
    """
    req_fd = os.dup(0)
    devnull_fd = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(devnull_fd, 0)
    finally:
        os.close(devnull_fd)
    result_fd = os.dup(1)
    os.dup2(2, 1)
    in_stream = os.fdopen(req_fd, "r", encoding="utf-8", errors="replace")
    out_stream = os.fdopen(result_fd, "w", encoding="utf-8")
    return in_stream, out_stream


def _ignore_termination_signals():
    """Keep serialized merge/unmerge/finalize atomic against terminal Ctrl-C."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def _sanitize_str(text):
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _sanitize_json_value(val):
    if isinstance(val, str):
        return _sanitize_str(val)
    if isinstance(val, dict):
        return {
            _sanitize_str(k) if isinstance(k, str) else k: _sanitize_json_value(v)
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(v) for v in val]
    return val


def _emit(out_stream, payload):
    out_stream.write(json.dumps(_sanitize_json_value(payload)) + "\n")
    out_stream.flush()


def _open_dir_nofollow(path, dir_fd=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    return os.open(path, flags, dir_fd=dir_fd)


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


def _read_file_nofollow_capped(dir_fd, name, max_bytes=_MAX_META_BYTES):
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC,
        dir_fd=dir_fd,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EPERM, f"refusing non-regular file: {name}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fp:
        data = fp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"file '{name}' exceeds {max_bytes}-byte limit")
    return data


def _open_regular_file_nofollow_at(dir_fd, name):
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC,
        dir_fd=dir_fd,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EPERM, f"refusing non-regular file: {name}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _extract_phase_environment(eff_build_dir, vdb_dir, is_rm, max_bytes=_MAX_ENV_BYTES):
    """Safely extracts `environment.bz2` into `<eff_build_dir>/temp/environment`
    strictly via `dir_fd` (`O_DIRECTORY | O_NOFOLLOW`), rejecting symlinks and
    capping decompressed bytes (`SEC-2`).
    """
    bdir_fd = _open_dir_nofollow(eff_build_dir)
    temp_fd = None
    src_fd = None
    try:
        temp_fd = _open_dir_nofollow("temp", dir_fd=bdir_fd)
        try:
            st = os.lstat("environment", dir_fd=temp_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISREG(st.st_mode):
                return
            err = errno.ELOOP if stat.S_ISLNK(st.st_mode) else errno.EPERM
            raise OSError(err, "refusing non-regular temp/environment")

        if not is_rm:
            try:
                bi_fd = _open_dir_nofollow("build-info", dir_fd=bdir_fd)
            except FileNotFoundError:
                bi_fd = None
            if bi_fd is not None:
                try:
                    src_fd = _open_regular_file_nofollow_at(bi_fd, "environment.bz2")
                except FileNotFoundError:
                    src_fd = None
                finally:
                    os.close(bi_fd)

        if src_fd is None and vdb_dir:
            try:
                vdb_fd = _open_dir_nofollow(vdb_dir)
            except FileNotFoundError:
                vdb_fd = None
            if vdb_fd is not None:
                try:
                    src_fd = _open_regular_file_nofollow_at(vdb_fd, "environment.bz2")
                except FileNotFoundError:
                    src_fd = None
                finally:
                    os.close(vdb_fd)

        if src_fd is None:
            return

        dst_fd = os.open(
            "environment",
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | _O_CLOEXEC,
            0o644,
            dir_fd=temp_fd,
        )
        created_env = True
        try:
            with os.fdopen(src_fd, "rb") as raw_src, os.fdopen(dst_fd, "wb") as dst_f:
                src_fd = None
                dst_fd = None
                with bz2.BZ2File(raw_src, "rb") as src_f:
                    total = 0
                    while True:
                        chunk = src_f.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise ValueError(
                                f"environment.bz2 exceeds {max_bytes}-byte limit"
                            )
                        dst_f.write(chunk)
            _write_file_nofollow(temp_fd, "environment.raw", b"", create_only=False)
        except BaseException:
            if dst_fd is not None:
                os.close(dst_fd)
            if created_env:
                try:
                    os.unlink("environment", dir_fd=temp_fd)
                except OSError:
                    pass
            raise
    finally:
        if src_fd is not None:
            os.close(src_fd)
        if temp_fd is not None:
            os.close(temp_fd)
        os.close(bdir_fd)


def _make_blockers_finder(portage, settings, trees, vardb, raw_blockers):
    """Builds the `blockers=` callable expected by `portage.merge` /
    `MergeProcess` (`vartree.py:2087, 4705-4720, 5181-5187`), returning
    installed `Package` objects (carrying `.cpv` and `.slot_atom`) (`MERGE-7`).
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


def _apply_roots(req):
    config_root = req.get("config_root")
    if config_root:
        os.environ["PORTAGE_CONFIGROOT"] = str(config_root)
    root = req.get("root")
    if root:
        os.environ["ROOT"] = str(root)
    if "eprefix" in req and req["eprefix"] is not None:
        os.environ["EPREFIX"] = str(req["eprefix"])
    _sanitize_sysroot()


def _import_portage():
    # `-I` isolates merge_helper.py itself (`sys.flags.safe_path == True`), but
    # does not strip `PYTHONSAFEPATH` from `os.environ`. Pop it before
    # initializing Portage so `doebuild` / `EbuildPhase` child phases never
    # inherit `PYTHONSAFEPATH=1` and break sibling-module Python imports.
    os.environ.pop("PYTHONSAFEPATH", None)
    import portage

    portage._internal_caller = True
    return portage


def _setup_posixish_locale(portage, settings, loop=None):
    """Applies Portage's EAPI >= 6 `posixish_locale` (`split_LC_ALL` +
    `async_check_locale`) before any `settings.environ()` call so non-empty
    `LC_ALL` (e.g. `LC_ALL=C.UTF-8`) never raises `config.environ()`'s
    `AssertionError`, while keeping `settings["LC_ALL"] = ""` so
    `settings.reset()` restores the original state cleanly.
    """
    from portage.eapi import eapi_requires_posixish_locale
    from portage.util.locale import split_LC_ALL

    if not eapi_requires_posixish_locale(settings.get("EAPI", "0")):
        return
    split_LC_ALL(settings)
    try:
        from _emerge.EbuildPhase import _setup_locale
        from portage.util._eventloop.global_event_loop import global_event_loop

        ev_loop = loop if loop is not None else global_event_loop()
        ev_loop.run_until_complete(_setup_locale(settings))
    except Exception:
        pass


def _ensure_repo_in_portdb(portage, ebuild_path):
    global _bintree_populated
    ebuild = portage.normalize_path(os.path.abspath(ebuild_path))
    ebuild_portdir = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.dirname(ebuild)))
    )
    ebuild = os.path.join(ebuild_portdir, *ebuild.split(os.path.sep)[-3:])
    if ebuild_portdir not in portage.portdb.porttrees:
        import shlex

        prev = portage.settings.get("PORTDIR_OVERLAY", "")
        os.environ["PORTDIR_OVERLAY"] = (
            f"{prev} {shlex.quote(ebuild_portdir)}".strip()
        )
        portage._reset_legacy_globals()
        _bintree_populated = False
    return ebuild, ebuild_portdir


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


def _normalize_metadata(portage, cpv_in, raw):
    from _emerge.Package import Package

    cat, pf = portage.catsplit(cpv_in)
    raw.setdefault("CATEGORY", cat)
    raw.setdefault("PF", pf)
    raw.setdefault("EAPI", "0")
    raw.setdefault("SLOT", "0")
    return {k: raw.get(k, "") for k in Package.metadata_keys}


def _make_pkg(portage, settings, trees, dbapi, cpv_in, metadata, type_name):
    from _emerge.Package import Package
    from _emerge.RootConfig import RootConfig

    cpv_obj = portage.versions._pkg_str(
        cpv_in, metadata=metadata, settings=settings, db=dbapi
    )
    return Package(
        built=(type_name in ("binary", "installed")),
        cpv=cpv_obj,
        installed=(type_name == "installed"),
        metadata=metadata,
        root_config=RootConfig(portage.settings, trees, None),
        type_name=type_name,
    )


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
    """Portage gpkg.py:818-843 precedence:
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


def _drain_elogs(portage):
    from portage.elog import mod_echo

    items = list(getattr(mod_echo, "_items", ()))
    mod_echo._items = []
    by_cpv = {}
    order = []
    for _root, key, logentries, _logfile, _binary in items:
        lines = []
        for phase in portage.const.EBUILD_PHASES:
            for msgtype, msgcontent in logentries.get(phase, ()):
                chunks = [msgcontent] if isinstance(msgcontent, str) else list(msgcontent)
                for chunk in chunks:
                    for part in str(chunk).splitlines():
                        text = part.strip()
                        if text:
                            lines.append(f"  * [{msgtype}] {text}")
        if lines:
            cpv = str(key)
            if cpv not in by_cpv:
                by_cpv[cpv] = []
                order.append(cpv)
            by_cpv[cpv].extend(lines)
    return [{"cpv": cpv, "messages": by_cpv[cpv]} for cpv in order]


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


def _get_consolidated_vdb_reader():
    try:
        from portage.dbapi import vartree as _vartree

        fields = getattr(_vartree, "_METADATA_FILE_FIELDS", None)
        reader = getattr(_vartree, "_read_metadata_file", None)
        if fields is not None and callable(reader):
            return fields, reader
    except Exception:
        pass
    return (), None


def _read_metadata_dir(portage, meta_dir, cpv_in):
    from _emerge.Package import Package

    raw = {}
    if meta_dir:
        try:
            meta_fd = _open_dir_nofollow(meta_dir)
        except OSError:
            meta_fd = None
        if meta_fd is not None:
            try:
                consolidated = None
                consolidated_fields, reader = _get_consolidated_vdb_reader()
                meta_file = os.path.join(meta_dir, "metadata")
                if reader is not None:
                    try:
                        st = os.lstat("metadata", dir_fd=meta_fd)
                        if stat.S_ISREG(st.st_mode):
                            consolidated = reader(meta_file)
                    except Exception:
                        consolidated = None
                for key in Package.metadata_keys:
                    if consolidated is not None and key in consolidated_fields:
                        val = str(consolidated.get(key, "")).strip()
                        if val:
                            raw[key] = val
                        continue
                    try:
                        data = _read_file_nofollow_capped(meta_fd, key)
                        raw[key] = data.decode("utf-8", errors="replace").strip()
                    except (OSError, ValueError):
                        pass
            finally:
                os.close(meta_fd)
    return _normalize_metadata(portage, cpv_in, raw)


def _is_under_dir(path, base):
    if not path or not base:
        return False
    rp, rb = os.path.realpath(path), os.path.realpath(base)
    return rp == rb or rp.startswith(rb + os.sep)


def _cmd_run_phase(portage, req):
    from portage.util._async.SchedulerInterface import SchedulerInterface
    from portage.util._eventloop.global_event_loop import global_event_loop
    from _emerge.EbuildPhase import EbuildPhase

    phase = req.get("phase")
    if phase not in ("pretend", "setup", "instprep", "preinst", "postinst", "prerm", "postrm"):
        return False, [], f"unsupported phase: {phase}"

    cpv_in = req["cpv"]
    cat, pf = portage.catsplit(cpv_in)
    merge_type = req.get("merge_type") or "binary"
    build_dir, image_dir, vdb_dir = req.get("build_dir"), req.get("image_dir"), req.get("vdb_dir")
    build_info_dir = os.path.join(build_dir, "build-info") if build_dir else None
    ebuild_path = req.get("ebuild_path")
    if not ebuild_path or not os.path.isfile(ebuild_path):
        bases = (vdb_dir, build_info_dir)
        ebuild_path = next((os.path.join(b, f"{pf}.ebuild") for b in bases if b and os.path.isfile(os.path.join(b, f"{pf}.ebuild"))), None)
    if not ebuild_path or not os.path.isfile(ebuild_path):
        return False, [], f"ebuild does not exist for {phase}: {ebuild_path}"

    is_rm = phase in ("prerm", "postrm")
    vdb_root = os.path.join(portage.settings["EROOT"], portage.const.VDB_PATH)
    is_non_repo = (
        _is_under_dir(ebuild_path, vdb_dir)
        or _is_under_dir(ebuild_path, vdb_root)
        or _is_under_dir(ebuild_path, build_info_dir)
    )
    use_portdb = False
    if not is_rm and merge_type != "binary" and not is_non_repo:
        cand_portdir = os.path.realpath(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(ebuild_path)))))
        if os.path.isdir(os.path.join(cand_portdir, "profiles")) or os.path.isdir(os.path.join(cand_portdir, "metadata")):
            ebuild_path, ebuild_portdir = _ensure_repo_in_portdb(portage, ebuild_path)
            trees = portage.db[portage.settings["EROOT"]]
            use_portdb = ebuild_portdir in trees["porttree"].dbapi.repositories.location_map
        else:
            trees = portage.db[portage.settings["EROOT"]]
    else:
        trees = portage.db[portage.settings["EROOT"]]
    _clear_vardb_cache(trees["vartree"].dbapi)

    if is_rm:
        dbapi = trees["vartree"].dbapi
    elif merge_type == "binary":
        dbapi = trees["bintree"].dbapi
    elif use_portdb:
        dbapi = trees["porttree"].dbapi
    else:
        dbapi = trees["vartree"].dbapi
    settings = portage.config(clone=portage.settings)
    meta_dir = (vdb_dir if (is_rm or phase == "postinst") else None) or build_info_dir or vdb_dir
    metadata = _read_metadata_dir(portage, meta_dir, cpv_in)
    if req.get("slot") and not metadata.get("SLOT"):
        metadata["SLOT"] = req["slot"]
    type_name = "installed" if dbapi is trees["vartree"].dbapi else ("binary" if merge_type == "binary" else "ebuild")
    settings.setcpv(_make_pkg(portage, settings, trees, dbapi, cpv_in, metadata, type_name))
    settings["EBUILD"] = ebuild_path
    settings.configdict["pkg"]["EMERGE_FROM"] = "binary" if merge_type == "binary" else "ebuild"
    settings.configdict["pkg"]["MERGE_TYPE"] = merge_type
    portage.doebuild_environment(ebuild_path, phase, settings=settings, db=dbapi)

    tmp_build_dir = None
    if not build_dir:
        tmp_base = os.path.join(os.path.realpath(settings["PORTAGE_TMPDIR"]), "mortis-phase", cat)
        portage.util.ensure_dirs(tmp_base)
        tmp_build_dir = tempfile.mkdtemp(prefix=f"{pf}-{phase}-", dir=tmp_base)
        portage.util.apply_secpass_permissions(
            tmp_build_dir, uid=portage.data.portage_uid, gid=portage.data.portage_gid, mode=0o755
        )
        eff_build_dir = tmp_build_dir
    else:
        portage.util.ensure_dirs(build_dir)
        eff_build_dir = build_dir
    settings["PORTAGE_BUILDDIR"] = eff_build_dir
    settings["T"] = os.path.join(eff_build_dir, "temp")
    settings["HOME"] = os.path.join(eff_build_dir, "homedir")
    settings["WORKDIR"] = os.path.join(eff_build_dir, "work")
    settings["SANDBOX_LOG"] = os.path.join(settings["T"], "sandbox.log")
    settings["FILESDIR"] = os.path.join(eff_build_dir, "files")
    try:
        loop = global_event_loop()
        _setup_posixish_locale(portage, settings, loop=loop)
        portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
        if image_dir:
            settings["D"] = image_dir.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = os.path.join(image_dir, eprefix).rstrip(os.sep) + os.sep if eprefix else settings["D"]
        if is_rm:
            settings.pop("REPLACING_VERSIONS", None)
            settings["REPLACED_BY_VERSION"] = str(req.get("replaced_by_version") or "")
            settings.backup_changes("REPLACED_BY_VERSION")
        else:
            settings.pop("REPLACED_BY_VERSION", None)
            settings["REPLACING_VERSIONS"] = str(req.get("replacing_versions") or "")
            settings.backup_changes("REPLACING_VERSIONS")
        if phase == "postinst" and vdb_dir:
            settings["PORTAGE_UPDATE_ENV"] = os.path.join(vdb_dir, "environment.bz2")
            settings.backup_changes("PORTAGE_UPDATE_ENV")

        scheduler = SchedulerInterface(loop)
        try:
            _extract_phase_environment(eff_build_dir, vdb_dir, is_rm)
        except (OSError, EOFError, ValueError) as exc:
            return (
                False,
                [],
                f"failed to extract environment for {phase} ({cpv_in}): {exc}",
            )

        task = EbuildPhase(background=False, phase=phase, scheduler=scheduler, settings=settings)
        task.start()
        ret = task.wait()
        import portage.elog

        portage.elog.elog_process(cpv_in, settings)
        if ret == os.EX_OK:
            return True, [], None
        if phase in ("postinst", "prerm", "postrm"):
            return True, [f"pkg_{phase} reported non-zero status {ret} for {cpv_in}"], None
        return False, [], f"pkg_{phase} failed with exit code {ret} for {cpv_in}"
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()
        if tmp_build_dir:
            _rmtree_force(tmp_build_dir, ignore_errors=True)


def _cmd_elog_process(portage, req):
    """Runs `portage.elog.elog_process` for a natively merged source build so
    non-`echo` `PORTAGE_ELOG_SYSTEM` modules (`save`, `save_summary`, `mail`,
    `syslog`, etc.) receive build-phase messages (`M-14`).
    """
    import portage.elog

    cpv_in = req["cpv"]
    build_dir = req.get("build_dir")
    if not build_dir:
        return True, [], None
    try:
        bdir_fd = _open_dir_nofollow(build_dir)
    except FileNotFoundError:
        return True, [], None
    try:
        temp_fd = _open_dir_nofollow("temp", dir_fd=bdir_fd)
        try:
            log_fd = _open_dir_nofollow("logging", dir_fd=temp_fd)
            os.close(log_fd)
        finally:
            os.close(temp_fd)
    except FileNotFoundError:
        return True, [], None
    finally:
        os.close(bdir_fd)

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    meta_dir = os.path.join(build_dir, "build-info")
    if not os.path.isdir(meta_dir) or os.path.islink(meta_dir):
        cat, pf = portage.catsplit(cpv_in)
        meta_dir = os.path.join(eroot, portage.const.VDB_PATH, cat, pf)
    metadata = _read_metadata_dir(portage, meta_dir, cpv_in)
    if req.get("slot") and not metadata.get("SLOT"):
        metadata["SLOT"] = req["slot"]
    if req.get("repo") and not metadata.get("repository"):
        metadata["repository"] = req["repo"]
    try:
        settings.setcpv(
            _make_pkg(portage, settings, trees, vardb, cpv_in, metadata, "installed")
        )
        _setup_posixish_locale(portage, settings)
        settings["PORTAGE_BUILDDIR"] = build_dir
        settings["T"] = os.path.join(build_dir, "temp")
        if req.get("log_path"):
            settings["PORTAGE_LOG_FILE"] = req["log_path"]
        portage.elog.elog_process(cpv_in, settings)
        return True, [], None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _cmd_env_update(portage, req):
    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    portage.env_update(
        makelinks=1,
        target_root=settings["ROOT"],
        env=settings,
        vardbapi=vardb,
    )
    _reload_portage_settings(portage)
    return True, [], None


def _handlers():
    return {
        "merge-ebuild": _cmd_merge_ebuild,
        "merge-binpkg": _cmd_merge_binpkg,
        "unmerge": _cmd_unmerge,
        "env-update": _cmd_env_update,
        "elog-process": _cmd_elog_process,
        "finalize-wave": _cmd_finalize_wave,
        "run-phase": _cmd_run_phase,
    }


def _flush_logs():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def _close_event_loop():
    try:
        from portage.util._eventloop.global_event_loop import global_event_loop

        global_event_loop().close()
    except Exception:
        pass


def _dispatch_one(out, portage, handlers, cmd, req):
    handler = handlers.get(cmd)
    if handler is None:
        _flush_logs()
        _emit(out, {"ok": False, "notices": [], "error": f"unknown cmd: {cmd}"})
        return False
    res = handler(portage, req)
    if len(res) == 4:
        ok, notices, err, extra = res
    else:
        ok, notices, err = res
        extra = None
    # Drain mod_echo._items on every RPC that may invoke elog_process so
    # accumulated elogs survive mid-wave daemon respawn or skipped finalize-wave.
    extra_elogs = _drain_elogs(portage)
    payload = {"ok": bool(ok), "notices": notices}
    if extra:
        payload.update(extra)
    if extra_elogs:
        existing = payload.get("elogs")
        if existing:
            payload["elogs"] = list(existing) + extra_elogs
        else:
            payload["elogs"] = extra_elogs
    if err:
        payload["error"] = err
    _flush_logs()
    _emit(out, payload)
    return bool(ok)


def _run_daemon(in_stream, out):
    global _bintree_populated
    _sanitize_sysroot()
    portage = _import_portage()
    handlers = _handlers()
    cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
    cur_root = os.environ.get("ROOT")
    cur_eprefix = os.environ.get("EPREFIX", "")
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return 0
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            cmd = req.get("cmd")
            if cmd == "quit":
                _flush_logs()
                _emit(out, {"ok": True, "notices": []})
                return 0
            req_cfg = req.get("config_root")
            req_root = req.get("root")
            has_eprefix = "eprefix" in req and req["eprefix"] is not None
            req_eprefix = str(req["eprefix"]) if has_eprefix else cur_eprefix
            if (
                (req_cfg and req_cfg != cur_config_root)
                or (req_root and req_root != cur_root)
                or (has_eprefix and req_eprefix != cur_eprefix)
            ):
                _restore_initial_portdir_overlay()
                _apply_roots(req)
                portage._reset_legacy_globals()
                _bintree_populated = False
                cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
                cur_root = os.environ.get("ROOT")
                cur_eprefix = os.environ.get("EPREFIX", "")
            _dispatch_one(out, portage, handlers, cmd, req)
        except BrokenPipeError:
            return 0
        except Exception as exc:
            _flush_logs()
            try:
                _emit(out, {"ok": False, "notices": [], "error": f"{type(exc).__name__}: {exc}"})
            except BrokenPipeError:
                return 0


def main():
    in_stream, out = _setup_io()
    _ignore_termination_signals()
    if len(sys.argv) < 2:
        try:
            _emit(out, {"ok": False, "notices": [], "error": "missing command"})
        except BrokenPipeError:
            return 0
        return 2
    cmd = sys.argv[1]
    try:
        if cmd == "daemon":
            return _run_daemon(in_stream, out)
        req = json.loads(in_stream.read() or "{}")
        _apply_roots(req)
        ok = _dispatch_one(out, _import_portage(), _handlers(), cmd, req)
        return 0 if ok else 1
    except BrokenPipeError:
        return 0
    except Exception as exc:
        _flush_logs()
        try:
            _emit(out, {"ok": False, "notices": [], "error": f"{type(exc).__name__}: {exc}"})
        except BrokenPipeError:
            return 0
        return 1
    finally:
        _close_event_loop()


if __name__ == "__main__":
    sys.exit(main())
