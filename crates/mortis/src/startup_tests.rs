//! Unit tests for `startup` (config root resolution, hook target
//! canonicalization, probe argument scanning, atomic writes, and `SignalHub`).

use mortis_solver::Engine as SolverEngine;

use super::*;

#[test]
fn solver_config_honors_cli_then_non_empty_env_then_root() {
    let empty = NativePaths::default();
    let from_env = solver_config_with(&empty, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("/env-cr")),
        "ROOT" => Some(OsString::from("/env-root")),
        _ => None,
    });
    assert_eq!(from_env.config_root, PathBuf::from("/env-cr"));
    assert_eq!(from_env.root, PathBuf::from("/env-root"));

    let empty_env = solver_config_with(&empty, |_| Some(OsString::new()));
    assert_eq!(empty_env.config_root, PathBuf::from("/"));
    assert_eq!(empty_env.root, PathBuf::from("/"));

    let cli = NativePaths {
        config_root: Some(PathBuf::from("/cli-cr")),
        root: None,
        repo_overrides: vec![("r".into(), PathBuf::from("/repo"))],
        ..Default::default()
    };
    let merged = solver_config_with(&cli, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("/env-cr")),
        "ROOT" => Some(OsString::from("/env-root")),
        _ => None,
    });
    assert_eq!(merged.config_root, PathBuf::from("/cli-cr"));
    assert_eq!(merged.root, PathBuf::from("/env-root"));
    assert_eq!(merged.repo_overrides.len(), 1);

    // `PORTAGE_OVERRIDE_EPREFIX` defaults `config_root` while leaving `root` unset
    // (empty) so `LoadOptions::with_unset_root()` honors `make.conf` `ROOT` (or `/`);
    // explicit `PORTAGE_CONFIGROOT` wins over `PORTAGE_OVERRIDE_EPREFIX`.
    let from_eprefix = solver_config_with(&empty, |k| match k {
        "PORTAGE_OVERRIDE_EPREFIX" => Some(OsString::from("/opt/prefix")),
        _ => None,
    });
    assert_eq!(from_eprefix.config_root, PathBuf::from("/opt/prefix"));
    assert_eq!(from_eprefix.root, PathBuf::new());

    let cfgroot_beats_eprefix = solver_config_with(&empty, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("/explicit-cr")),
        "PORTAGE_OVERRIDE_EPREFIX" => Some(OsString::from("/opt/prefix")),
        _ => None,
    });
    assert_eq!(
        cfgroot_beats_eprefix.config_root,
        PathBuf::from("/explicit-cr")
    );
    assert_eq!(cfgroot_beats_eprefix.root, PathBuf::new());
}

#[test]
fn canonicalize_hook_targets_normalizes_bare_sets_and_atoms() {
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let dest = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &dest);
            } else {
                std::fs::copy(entry.path(), dest).unwrap();
            }
        }
    }

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/portage");
    let tmp =
        TempDir(std::env::temp_dir().join(format!("mortis-startup-canon-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    copy_tree(&fixture, &tmp.0);

    let cfg = SolverConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        repo_overrides: vec![("test".into(), tmp.0.join("repo"))],
        ..Default::default()
    };
    let (data, _) = SolverEngine::new(cfg)
        .with_host_env(false)
        .load_data()
        .unwrap();
    let raw: Vec<String> = [
        "world",
        "system",
        "@world",
        "@selected",
        "delta",
        "delta:0",
        "delta::test",
        "app-misc/alpha",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let canon = canonicalize_hook_targets(&data, &raw);
    assert_eq!(
        canon,
        [
            "@world",
            "@system",
            "@world",
            "@selected",
            "dev-libs/delta",
            "dev-libs/delta:0",
            "dev-libs/delta::test",
            "app-misc/alpha",
        ]
    );
}

#[test]
fn probe_targets_filters_flags_and_option_values() {
    let args: Vec<OsString> = [
        "-uDN",
        "--verbose-conflicts",
        "--jobs",
        "4",
        "--backtrack",
        "30",
        "--backtrack=50",
        "--with-bdeps",
        "y",
        "--ask",
        "y",
        "@world",
        "app-misc/hello",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    assert_eq!(probe_targets(&args), ["@world", "app-misc/hello"]);

    let bare_j: Vec<OsString> = ["-j", "@system"].into_iter().map(OsString::from).collect();
    assert_eq!(probe_targets(&bare_j), ["@system"]);
}

#[test]
fn probe_root_overrides_extracts_last_roots_and_stops_at_double_dash() {
    let args: Vec<OsString> = [
        "-uDN",
        "--config-root",
        "/cr1",
        "--root=/r1",
        "--config-root=/cr2",
        "--",
        "--root=/ignored",
        "@world",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    assert_eq!(
        probe_root_overrides(&args),
        (Some(PathBuf::from("/cr2")), Some(PathBuf::from("/r1")))
    );
}

#[test]
fn atomic_write_safe_uses_unique_nofollow_temp_and_preserves_mode() {
    let dir = std::env::temp_dir().join(format!("mortis-atomic-safe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("world");
    fs::write(&target, b"old\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

    // Pre-seed a predictable legacy `.world.mortis.<pid>.tmp` symlink trap:
    // `atomic_write_safe` must never touch or follow it.
    let trap_dest = dir.join("trap-victim");
    fs::write(&trap_dest, b"untouched").unwrap();
    let legacy_tmp = dir.join(format!(".world.mortis.{}.tmp", std::process::id()));
    std::os::unix::fs::symlink(&trap_dest, &legacy_tmp).unwrap();

    atomic_write_safe(&target, b"new\n", 0o644, None, None).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new\n");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::read(&trap_dest).unwrap(), b"untouched");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn term_signals_next_signal_drains_repeated_signals_without_exiting() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let hub = Arc::new(SignalHub::new());
        let sigs = hub.register(None);
        assert!(hub.dispatch("SIGINT"));
        assert_eq!(sigs.next_signal().await, "SIGINT");
        // Second signal while `sigs` is still alive must still find an active
        // subscriber (returning `true`) and deliver cleanly.
        assert!(hub.dispatch("SIGTERM"));
        assert_eq!(sigs.next_signal().await, "SIGTERM");
        drop(sigs);
        assert!(!hub.dispatch("SIGINT"));
    });
}

#[test]
fn e2_07_root_normalization_collapses_empty_whitespace_relative_and_slashes() {
    let cwd = Path::new("/work/project");

    // 1. Explicit CLI empty/whitespace `--root ""` / `--config-root "   "` maps to "/"
    //    (never CWD) and overrides ambient env ROOT / PORTAGE_CONFIGROOT.
    let cli_empty = NativePaths {
        config_root: Some(PathBuf::from("   ")),
        root: Some(PathBuf::from("")),
        ..Default::default()
    };
    let resolved = solver_config_with_cwd(&cli_empty, cwd, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("/env-cr")),
        "ROOT" => Some(OsString::from("/env-root")),
        _ => None,
    });
    assert_eq!(resolved.config_root, PathBuf::from("/"));
    assert_eq!(resolved.root, PathBuf::from("/"));

    // 2. Whitespace-only env vars fall back to "/".
    let ws_env = solver_config_with_cwd(&NativePaths::default(), cwd, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("  \t ")),
        "ROOT" => Some(OsString::from("   ")),
        _ => None,
    });
    assert_eq!(ws_env.config_root, PathBuf::from("/"));
    assert_eq!(ws_env.root, PathBuf::from("/"));

    // 3. Relative paths are absolutized against cwd; `///`, `.`, `..` collapsed.
    let rel_env = solver_config_with_cwd(&NativePaths::default(), cwd, |k| match k {
        "PORTAGE_CONFIGROOT" => Some(OsString::from("sub/./cr/../cfg///")),
        "ROOT" => Some(OsString::from("subroot///")),
        _ => None,
    });
    assert_eq!(rel_env.config_root, PathBuf::from("/work/project/sub/cfg"));
    assert_eq!(rel_env.root, PathBuf::from("/work/project/subroot"));

    let slashed = solver_config_with_cwd(
        &NativePaths {
            config_root: Some(PathBuf::from("/mnt///cr/.//")),
            root: Some(PathBuf::from("/mnt///target/..//alt///")),
            ..Default::default()
        },
        cwd,
        |_| None,
    );
    assert_eq!(slashed.config_root, PathBuf::from("/mnt/cr"));
    assert_eq!(slashed.root, PathBuf::from("/mnt/alt"));

    // 4. `probe_root_overrides` normalizes `--root=""` and `--config-root /mnt///`.
    let args: Vec<OsString> = ["--root=", "--config-root", "/mnt///cr/"]
        .into_iter()
        .map(OsString::from)
        .collect();
    assert_eq!(
        probe_root_overrides(&args),
        (Some(PathBuf::from("/mnt/cr")), Some(PathBuf::from("/")))
    );

    // 5. Unset CLI `--root` and unset env `ROOT` yield empty `SolverConfig.root`,
    //    so `Engine::load_config` uses `LoadOptions::with_unset_root()` and honors
    //    `make.conf` `ROOT`, while explicit `--root ""` / `ROOT=""` stays `"/"`.
    let tmp =
        std::env::temp_dir().join(format!("mortis-e2-07-makeconf-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let etc = tmp.join("etc/portage");
    let target_root = tmp.join("stage3");
    let repo = tmp.join("repo");
    let prof = repo.join("profiles/default");
    fs::create_dir_all(&etc).unwrap();
    fs::create_dir_all(&target_root).unwrap();
    fs::create_dir_all(&prof).unwrap();
    fs::write(prof.join("eapi"), "8\n").unwrap();
    fs::write(prof.join("make.defaults"), "ARCH=\"amd64\"\n").unwrap();
    std::os::unix::fs::symlink(&prof, etc.join("make.profile")).unwrap();
    fs::write(
        etc.join("make.conf"),
        format!("ROOT=\"{}\"\n", target_root.display()),
    )
    .unwrap();
    let cfg_unset = solver_config_with_cwd(
        &NativePaths {
            config_root: Some(tmp.clone()),
            root: None,
            repo_overrides: vec![("gentoo".into(), repo.clone())],
            ..Default::default()
        },
        cwd,
        |_| None,
    );
    assert_eq!(cfg_unset.root, PathBuf::new());
    let loaded_unset = SolverEngine::new(cfg_unset)
        .with_host_env(false)
        .load_config()
        .unwrap();
    assert_eq!(loaded_unset.root, target_root);

    let cfg_explicit_empty = solver_config_with_cwd(
        &NativePaths {
            config_root: Some(tmp.clone()),
            root: Some(PathBuf::from("")),
            repo_overrides: vec![("gentoo".into(), repo)],
            ..Default::default()
        },
        cwd,
        |_| None,
    );
    assert_eq!(cfg_explicit_empty.root, PathBuf::from("/"));
    let loaded_explicit = SolverEngine::new(cfg_explicit_empty)
        .with_host_env(false)
        .load_config()
        .unwrap();
    assert_eq!(loaded_explicit.root, PathBuf::from("/"));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn par9_run_pre_resolve_phase_uses_initial_config_root_when_loaded() {
    let cfg = SolverConfig {
        config_root: PathBuf::from("/nonexistent-mortis-par9-cfg"),
        root: PathBuf::new(),
        ..Default::default()
    };
    let loaded = PortageConfig {
        config_root: cfg.config_root.clone(),
        root: PathBuf::from("/mnt/make-conf-stage3"),
        ..PortageConfig::default()
    };

    // When `initial_config` loaded with `make.conf` `ROOT`, `HookContext.root` MUST reflect it.
    let PreResolvePhase::Continue { ctx, .. } = run_pre_resolve_phase(
        "weave",
        &cfg,
        true,
        true,
        &[],
        Some(&loaded),
        Output::Human,
        ColorChoice::Never,
    )
    .unwrap() else {
        panic!("expected Continue");
    };
    assert_eq!(ctx.root, PathBuf::from("/mnt/make-conf-stage3"));
    assert_eq!(ctx.config_root, cfg.config_root);

    // Cold-start fallback (initial_config = None) falls back cleanly to "/".
    let PreResolvePhase::Continue { ctx: cold_ctx, .. } = run_pre_resolve_phase(
        "weave",
        &cfg,
        true,
        true,
        &[],
        None,
        Output::Human,
        ColorChoice::Never,
    )
    .unwrap() else {
        panic!("expected Continue");
    };
    assert_eq!(cold_ctx.root, PathBuf::from("/"));
}
