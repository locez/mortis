"""Slim native Portage lifecycle bridge (`run-phase`, `elog-process`, `env-update`).

Isolates fd 0 -> /dev/null and fd 1 -> stderr before importing portage so child
processes never inherit live JSON-RPC pipes and stdout stays strict JSON lines.
"""

import errno
import json
import os
import signal
import stat
import sys

_MAX_META_BYTES = 4 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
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
    """Keep serialized phase/env-update operations atomic against Ctrl-C."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def _sanitize_str(text):
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _sanitize_json_value(val):
    if isinstance(val, str):
        return _sanitize_str(val)
    if isinstance(val, dict):
        return {
            (_sanitize_str(k) if isinstance(k, str) else k): _sanitize_json_value(v)
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(v) for v in val]
    return val


def _flush_logs():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def _emit(out_stream, payload):
    _flush_logs()
    out_stream.write(json.dumps(_sanitize_json_value(payload)) + "\n")
    out_stream.flush()


def _open_dir_nofollow(path, dir_fd=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    return os.open(path, flags, dir_fd=dir_fd)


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
    # `-I` isolates this script itself (`sys.flags.safe_path == True`), but
    # does not strip `PYTHONSAFEPATH` from `os.environ`. Pop it before
    # initializing Portage so child ebuild phases never inherit
    # `PYTHONSAFEPATH=1` and break sibling-module Python imports.
    os.environ.pop("PYTHONSAFEPATH", None)
    import portage

    portage._internal_caller = True
    return portage


def _setup_posixish_locale(portage, settings, loop=None):
    """Applies Portage's EAPI >= 6 `posixish_locale` (`split_LC_ALL` +
    `async_check_locale`) before any `settings.environ()` call.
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
    ebuild = portage.normalize_path(os.path.abspath(ebuild_path))
    portdir = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.dirname(ebuild)))
    )
    ebuild = os.path.join(portdir, *ebuild.split(os.path.sep)[-3:])
    if portdir not in portage.portdb.porttrees:
        import shlex

        prev = portage.settings.get("PORTDIR_OVERLAY", "")
        os.environ["PORTDIR_OVERLAY"] = f"{prev} {shlex.quote(portdir)}".strip()
        portage._reset_legacy_globals()
    return ebuild, portdir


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
                chunks = (
                    [msgcontent] if isinstance(msgcontent, str) else list(msgcontent)
                )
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


def _read_metadata_dir(portage, meta_dir, cpv_in):
    from _emerge.Package import Package
    from portage.dbapi import vartree as _vartree

    raw = {}
    meta_fd = None
    if meta_dir:
        try:
            meta_fd = _open_dir_nofollow(meta_dir)
        except OSError:
            meta_fd = None
    if meta_fd is not None:
        try:
            cons = None
            fields = getattr(_vartree, "_METADATA_FILE_FIELDS", None) or ()
            reader = getattr(_vartree, "_read_metadata_file", None)
            if callable(reader):
                try:
                    if stat.S_ISREG(os.lstat("metadata", dir_fd=meta_fd).st_mode):
                        cons = reader(os.path.join(meta_dir, "metadata"))
                except Exception:
                    pass
            for key in Package.metadata_keys:
                if cons is not None and key in fields:
                    val = str(cons.get(key, "")).strip()
                    if val:
                        raw[key] = val
                else:
                    try:
                        raw[key] = (
                            _read_file_nofollow_capped(meta_fd, key)
                            .decode("utf-8", errors="replace")
                            .strip()
                        )
                    except (OSError, ValueError):
                        pass
        finally:
            os.close(meta_fd)

    cat, pf = portage.catsplit(cpv_in)
    raw.setdefault("CATEGORY", cat)
    raw.setdefault("PF", pf)
    raw.setdefault("EAPI", "0")
    raw.setdefault("SLOT", "0")
    return {k: raw.get(k, "") for k in Package.metadata_keys}


def _cmd_run_phase(portage, req):
    from portage.util._async.SchedulerInterface import SchedulerInterface
    from portage.util._eventloop.global_event_loop import global_event_loop
    from _emerge.EbuildPhase import EbuildPhase
    import portage.elog

    phase = req.get("phase")
    if phase not in (
        "pretend",
        "setup",
        "instprep",
        "preinst",
        "postinst",
        "prerm",
        "postrm",
    ):
        return False, [], f"unsupported phase: {phase}"

    cpv_in = req["cpv"]
    merge_type = req.get("merge_type") or "binary"
    _cat, pf = portage.catsplit(cpv_in)
    build_dir = req.get("build_dir")
    image_dir = req.get("image_dir")
    vdb_dir = req.get("vdb_dir")
    if not build_dir:
        return (
            False,
            [],
            f"run-phase requires pre-staged build_dir for {phase} ({cpv_in})",
        )

    binfo = os.path.join(build_dir, "build-info")
    binfo = binfo if (os.path.isdir(binfo) and not os.path.islink(binfo)) else None

    ebuild_path = req.get("ebuild_path")
    if not ebuild_path or not os.path.isfile(ebuild_path):
        ebuild_path = None
        for candidate_dir in (vdb_dir, binfo):
            if candidate_dir:
                candidate = os.path.join(candidate_dir, f"{pf}.ebuild")
                if os.path.isfile(candidate):
                    ebuild_path = candidate
                    break
    if not ebuild_path:
        return False, [], f"ebuild does not exist for {phase}: {req.get('ebuild_path')}"

    is_rm = phase in ("prerm", "postrm")
    vdb_root = os.path.join(portage.settings["EROOT"], portage.const.VDB_PATH)
    rp = os.path.realpath(ebuild_path)
    is_non_repo = False
    for non_repo_base in (vdb_dir, vdb_root, binfo):
        if non_repo_base:
            base_rp = os.path.realpath(non_repo_base)
            if rp == base_rp or rp.startswith(base_rp + os.sep):
                is_non_repo = True
                break

    portdir = None
    if not is_rm and merge_type != "binary" and not is_non_repo:
        cand = os.path.realpath(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(ebuild_path))))
        )
        if os.path.isdir(os.path.join(cand, "profiles")) or os.path.isdir(
            os.path.join(cand, "metadata")
        ):
            ebuild_path, portdir = _ensure_repo_in_portdb(portage, ebuild_path)

    trees = portage.db[portage.settings["EROOT"]]
    use_portdb = bool(
        portdir and portdir in trees["porttree"].dbapi.repositories.location_map
    )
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
    if (is_rm or phase == "postinst") and vdb_dir:
        meta_dir = vdb_dir
    else:
        meta_dir = binfo or vdb_dir
    metadata = _read_metadata_dir(portage, meta_dir, cpv_in)
    if req.get("slot") and not metadata.get("SLOT"):
        metadata["SLOT"] = req["slot"]

    if dbapi is trees["vartree"].dbapi:
        type_name = "installed"
    elif merge_type == "binary":
        type_name = "binary"
    else:
        type_name = "ebuild"

    settings.setcpv(
        _make_pkg(portage, settings, trees, dbapi, cpv_in, metadata, type_name)
    )
    settings["EBUILD"] = ebuild_path
    settings.configdict["pkg"]["EMERGE_FROM"] = (
        "binary" if merge_type == "binary" else "ebuild"
    )
    settings.configdict["pkg"]["MERGE_TYPE"] = merge_type
    portage.doebuild_environment(ebuild_path, phase, settings=settings, db=dbapi)
    settings["PORTAGE_BUILDDIR"] = build_dir
    for key, sub in (
        ("T", "temp"),
        ("HOME", "homedir"),
        ("WORKDIR", "work"),
        ("FILESDIR", "files"),
    ):
        settings[key] = os.path.join(build_dir, sub)
    settings["SANDBOX_LOG"] = os.path.join(settings["T"], "sandbox.log")

    try:
        loop = global_event_loop()
        _setup_posixish_locale(portage, settings, loop=loop)
        portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
        if image_dir:
            settings["D"] = image_dir.rstrip(os.sep) + os.sep
            ep = settings.get("EPREFIX", "").lstrip(os.sep)
            if ep:
                settings["ED"] = os.path.join(image_dir, ep).rstrip(os.sep) + os.sep
            else:
                settings["ED"] = settings["D"]

        if is_rm:
            set_k = "REPLACED_BY_VERSION"
            pop_k = "REPLACING_VERSIONS"
            raw_v = req.get("replaced_by_version")
        else:
            set_k = "REPLACING_VERSIONS"
            pop_k = "REPLACED_BY_VERSION"
            raw_v = req.get("replacing_versions")
        settings.pop(pop_k, None)
        settings[set_k] = str(raw_v or "")
        settings.backup_changes(set_k)

        if phase == "postinst" and vdb_dir:
            settings["PORTAGE_UPDATE_ENV"] = os.path.join(vdb_dir, "environment.bz2")
            settings.backup_changes("PORTAGE_UPDATE_ENV")

        task = EbuildPhase(
            background=False,
            phase=phase,
            scheduler=SchedulerInterface(loop),
            settings=settings,
        )
        task.start()
        ret = task.wait()
        portage.elog.elog_process(cpv_in, settings)
        if ret == os.EX_OK:
            return True, [], None
        if phase in ("postinst", "prerm", "postrm"):
            return (
                True,
                [f"pkg_{phase} reported non-zero status {ret} for {cpv_in}"],
                None,
            )
        return False, [], f"pkg_{phase} failed with exit code {ret} for {cpv_in}"
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _cmd_elog_process(portage, req):
    import portage.elog

    cpv_in = req["cpv"]
    build_dir = req.get("build_dir")
    if not build_dir:
        return True, [], None
    fd = None
    try:
        for sub in (build_dir, "temp", "logging"):
            nxt = _open_dir_nofollow(sub, dir_fd=fd)
            if fd is not None:
                os.close(fd)
            fd = nxt
    except FileNotFoundError:
        return True, [], None
    finally:
        if fd is not None:
            os.close(fd)

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    meta_dir = os.path.join(build_dir, "build-info")
    if not os.path.isdir(meta_dir) or os.path.islink(meta_dir):
        meta_dir = os.path.join(
            eroot, portage.const.VDB_PATH, *portage.catsplit(cpv_in)
        )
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
    vardb = portage.db[portage.settings["EROOT"]]["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    portage.env_update(
        makelinks=1,
        target_root=settings["ROOT"],
        env=settings,
        vardbapi=vardb,
    )
    _reload_portage_settings(portage)
    if not req.get("finalize"):
        return True, [], None
    refreshed = portage.config(clone=portage.settings)
    return True, [], None, {
        "config_protect": refreshed.get("CONFIG_PROTECT", "").split(),
        "config_protect_mask": refreshed.get("CONFIG_PROTECT_MASK", "").split(),
        "eroot": refreshed["EROOT"],
        "noinfo": "noinfo" in refreshed.features,
        "infopath": refreshed.get("INFOPATH", ""),
        "infodir": refreshed.get("INFODIR", ""),
    }


_HANDLERS = {
    "run-phase": _cmd_run_phase,
    "elog-process": _cmd_elog_process,
    "env-update": _cmd_env_update,
}


def _close_event_loop():
    if "portage.util._eventloop.global_event_loop" not in sys.modules:
        return
    try:
        from portage.util._eventloop.global_event_loop import global_event_loop

        global_event_loop().close()
    except Exception:
        pass


def _dispatch_one(out, portage, cmd, req):
    handler = _HANDLERS.get(cmd)
    if handler is None:
        _emit(out, {"ok": False, "notices": [], "error": f"unknown cmd: {cmd}"})
        return False
    res = handler(portage, req)
    if len(res) == 4:
        ok, notices, err, extra = res
    else:
        ok, notices, err = res
        extra = None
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
    _emit(out, payload)
    return bool(ok)


def _run_daemon(in_stream, out):
    _sanitize_sysroot()
    portage = _import_portage()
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
                cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
                cur_root = os.environ.get("ROOT")
                cur_eprefix = os.environ.get("EPREFIX", "")
            _dispatch_one(out, portage, cmd, req)
        except BrokenPipeError:
            return 0
        except Exception as exc:
            try:
                _emit(
                    out,
                    {
                        "ok": False,
                        "notices": [],
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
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
        ok = _dispatch_one(out, _import_portage(), cmd, req)
        return 0 if ok else 1
    except BrokenPipeError:
        return 0
    except Exception as exc:
        try:
            _emit(
                out,
                {
                    "ok": False,
                    "notices": [],
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
        except BrokenPipeError:
            return 0
        return 1
    finally:
        _close_event_loop()


if __name__ == "__main__":
    sys.exit(main())
