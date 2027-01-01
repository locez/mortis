"""Slim native Portage lifecycle bridge (`run-phase`, `elog-process`, `env-update`).

Appended to `merge_common.py` by `portage_merge_worker.rs`.
"""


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

    return _normalize_metadata(portage, cpv_in, raw)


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
            os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.abspath(ebuild_path)))
            )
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


if __name__ == "__main__":
    sys.exit(main())
