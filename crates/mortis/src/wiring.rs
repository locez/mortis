//! Coeffect wiring for `mortis fetch` and `mortis resolve`: fibers that
//! materialize capabilities (`Arc<dyn EventSink>`, `Arc<dyn SignatureVerifier>`,
//! `Arc<dyn Resolver>`) through `mortis_kernel::weave` in deterministic order.
//! Optional fetch fibers that cannot provide simply skip (clean degradation).

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use mortis_exec::{
    BuildRunner, EmergeLog, ExecEventSink, MergeProvider, NativeMergeProvider, PortageBuildRunner,
    PortageMergeConfig, PortageMergeProvider, PortageRunnerConfig, WorldDeselect, WorldTargets,
};
use mortis_fetch::http::HttpTransport;
use mortis_fetch::{BinhostRefreshOptions, EventSink, refresh_binhost_indexes};
use mortis_kernel::{CapId, Capabilities, Fiber, weave};
use mortis_plan::{FetchManifest, ResolveRequest, SignaturePolicy};
use mortis_solver::{Engine as SolverEngine, SolverConfig, SolverData};
use mortis_store::config::PortageConfig;
use mortis_store::keyring::load_keyblocks;
use mortis_store::signature::{PgpVerifier, SignatureVerifier};

use crate::args::{CommandKind, MergeBackend, Output, Verbosity};
use crate::output::{ColorChoice, Style};
use crate::weave_dash::DashMode;
use crate::{output, weave_out};

/// Fiber error type.
pub(crate) type WireError = Box<dyn Error + Send + Sync>;

/// Loads [`PortageConfig`] quickly (~5 ms) from `cfg` + host env so callers
/// can apply `EMERGE_DEFAULT_OPTS` (including `--color=n` / `-q`) *before*
/// starting any spinner or repository scan.
pub(crate) fn load_portage_config(cfg: &SolverConfig) -> Result<PortageConfig, String> {
    SolverEngine::new(cfg.clone())
        .load_config()
        .map_err(output::format_plan_error)
}

/// Phase-0 explicit remote binhost `Packages` index refresh (`PAR-3`, H5).
///
/// Runs HTTP refresh strictly when `request.getbinpkg` (`-g`/`-G`) or
/// `FEATURES="getbinpkg"` (unless `--getbinpkg=n`) is active and returns any
/// in-memory `Packages` index overrides (used when `<eroot>/var/cache/edb/binhost`
/// is read-only) for subsequent read-only [`load_solver_data_readonly`].
pub(crate) fn refresh_binhosts_phase0(
    config: &PortageConfig,
    request: &ResolveRequest,
    verbosity: Verbosity,
    color: ColorChoice,
) -> BTreeMap<String, Vec<u8>> {
    if !request.remote_binpkgs_enabled(config.features.contains("getbinpkg"))
        || config.binrepos.is_empty()
    {
        return BTreeMap::new();
    }
    let transport = HttpTransport::from_make_conf(&config.make_conf);
    let report = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(refresh_binhost_indexes(
            &transport,
            config,
            &BinhostRefreshOptions::default(),
        )),
        Err(err) => mortis_fetch::BinhostRefreshReport {
            warnings: vec![format!("binhost refresh runtime failed: {err}")],
            ..Default::default()
        },
    };
    if verbosity != Verbosity::Quiet {
        let warn = Style::for_stderr(color).paint("33;1", "warning:");
        for msg in &report.warnings {
            eprintln!("mortis: {warn} {msg}");
        }
    }
    report.in_memory_indexes
}

/// Strictly read-only repository, VDB, and binary-package index loader using an
/// already-loaded [`PortageConfig`] and any Phase-0 refreshed binhost index
/// bytes from [`refresh_binhosts_phase0`]. Never performs network I/O or writes
/// `repo-index-*.bin`.
pub(crate) fn load_solver_data_readonly(
    config: PortageConfig,
    binhost_overrides: &BTreeMap<String, Vec<u8>>,
) -> Result<(SolverData, u64), String> {
    SolverEngine::load_data_with_binhost_overrides(config, binhost_overrides)
        .map_err(output::format_plan_error)
}

/// Builds the fetch engine's capability context from the plan and output mode.
pub(crate) fn capabilities(
    manifest: FetchManifest,
    output: Output,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(manifest)?;
    caps.provide(output)?;
    caps.provide(verbosity)?;
    caps.provide(color)?;
    weave::<WireError>(&mut caps, &[&Progress, &Keyring])?;
    Ok(caps)
}

/// Builds the resolver's capability context from `SolverConfig`.
pub(crate) fn resolve_capabilities(config: SolverConfig) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(config)?;
    weave::<WireError>(&mut caps, &[&NativeResolver])?;
    Ok(caps)
}

/// Builds the execution scheduler's capability context (`BuildRunner`,
/// `MergeProvider`, `WorldTargets`, `WorldDeselect`, `EmergeLog`, plus optional
/// `ExecEventSink`, `LiveDashboard`, and `SignatureVerifier`) via
/// `mortis_kernel::weave`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn weave_capabilities(
    config: &PortageConfig,
    merge_backend: MergeBackend,
    dash_mode: DashMode,
    invoked_as: CommandKind,
    output: Output,
    verbosity: Verbosity,
    color: ColorChoice,
    total_actions: usize,
    max_jobs: usize,
    needs_verifier: bool,
    world_targets: Vec<String>,
    world_deselect: Vec<String>,
) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(output)?;
    caps.provide(merge_backend)?;
    caps.provide(config.clone())?;
    caps.provide(PortageRunnerConfig::from_config(config))?;
    caps.provide(WorldTargets(world_targets))?;
    if !world_deselect.is_empty() {
        caps.provide(WorldDeselect(world_deselect))?;
    }
    caps.provide(Arc::new(EmergeLog::from_config(config)))?;
    caps.provide(WeaveSpec {
        dash_mode,
        invoked_as,
        verbosity,
        color,
        total_actions,
        max_jobs,
        gpg_dir: config.gpg_dir.clone(),
        needs_verifier,
    })?;
    weave::<WireError>(
        &mut caps,
        &[
            &WeaveProgress,
            &WeaveKeyring,
            &WeaveBuildRunner,
            &WeaveMergeProvider,
        ],
    )?;
    Ok(caps)
}

/// `PortageRunnerConfig` → `Arc<dyn BuildRunner>` (Phase 3A `ebuild` runner).
struct WeaveBuildRunner;

impl Fiber for WeaveBuildRunner {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-build-runner"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn BuildRunner>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<PortageRunnerConfig>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let cfg = caps.inject::<PortageRunnerConfig>(self.name())?.clone();
        let runner: Arc<dyn BuildRunner> = Arc::new(PortageBuildRunner::new(cfg));
        caps.provide(runner)?;
        Ok(())
    }
}

/// `MergeBackend` + `PortageConfig` (+ optional `SignatureVerifier`) →
/// `Arc<dyn MergeProvider>` (`PortageMergeProvider` or `NativeMergeProvider`).
struct WeaveMergeProvider;

impl Fiber for WeaveMergeProvider {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-merge-provider"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn MergeProvider>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<MergeBackend>(), CapId::of::<PortageConfig>()]
    }

    fn optional(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let backend = *caps.inject::<MergeBackend>(self.name())?;
        let config = caps.inject::<PortageConfig>(self.name())?;
        let merger: Arc<dyn MergeProvider> = match backend {
            MergeBackend::Portage => Arc::new(PortageMergeProvider::new(
                PortageMergeConfig::from_config(config),
            )),
            MergeBackend::Native => {
                let verifier = caps.optional::<Arc<dyn SignatureVerifier>>().cloned();
                Arc::new(NativeMergeProvider::from_config(config, verifier))
            }
        };
        caps.provide(merger)?;
        Ok(())
    }
}

struct WeaveSpec {
    dash_mode: DashMode,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    color: ColorChoice,
    total_actions: usize,
    max_jobs: usize,
    gpg_dir: Option<std::path::PathBuf>,
    needs_verifier: bool,
}

/// `Output` + action count + job limit → `Arc<dyn ExecEventSink>` + optional
/// `LiveDashboard` (none for `--json`).
struct WeaveProgress;

impl Fiber for WeaveProgress {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-progress"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![
            CapId::of::<Arc<dyn ExecEventSink>>(),
            CapId::of::<weave_out::LiveDashboard>(),
        ]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<Output>(), CapId::of::<WeaveSpec>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let output = *caps.inject::<Output>(self.name())?;
        let spec = caps.inject::<WeaveSpec>(self.name())?;
        let (sink, dash) = weave_out::sink_and_dashboard(
            output,
            spec.dash_mode,
            spec.invoked_as,
            spec.total_actions,
            spec.max_jobs,
            spec.verbosity,
            spec.color,
        );
        if let Some(sink) = sink {
            caps.provide(sink)?;
        }
        if let Some(dash) = dash {
            caps.provide(dash)?;
        }
        Ok(())
    }
}

/// Optional `gpg_dir` → `Arc<dyn SignatureVerifier>` for binpkg verification.
struct WeaveKeyring;

impl Fiber for WeaveKeyring {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-keyring"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<WeaveSpec>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let spec = caps.inject::<WeaveSpec>(self.name())?;
        if !spec.needs_verifier {
            return Ok(());
        }
        if let Some(v) = load_verifier(spec.gpg_dir.as_deref(), spec.color) {
            caps.provide(v)?;
        }
        Ok(())
    }
}

/// `SolverConfig` → `SolverEngine` (pure-Rust `mortis-solver` provider).
struct NativeResolver;

impl Fiber for NativeResolver {
    type Error = WireError;

    fn name(&self) -> &str {
        "native-resolver"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<SolverEngine>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<SolverConfig>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let config = caps.inject::<SolverConfig>(self.name())?.clone();
        caps.provide(SolverEngine::new(config))?;
        Ok(())
    }
}

/// `Output` → event sink (none for `--json`).
struct Progress;

impl Fiber for Progress {
    type Error = WireError;

    fn name(&self) -> &str {
        "progress"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![
            CapId::of::<Arc<dyn EventSink>>(),
            CapId::of::<output::FetchDashboard>(),
        ]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![
            CapId::of::<Output>(),
            CapId::of::<Verbosity>(),
            CapId::of::<ColorChoice>(),
        ]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let out = *caps.inject::<Output>(self.name())?;
        let verb = *caps.inject::<Verbosity>(self.name())?;
        let color = *caps.inject::<ColorChoice>(self.name())?;
        let (sink, dash) = output::sink_and_dashboard(out, verb, color);
        if let Some(sink) = sink {
            caps.provide(sink)?;
        }
        if let Some(dash) = dash {
            caps.provide(dash)?;
        }
        Ok(())
    }
}

/// Plan settings → signature verifier, only when some binpkg needs one
/// and `gpg_dir` yields keys.
struct Keyring;

impl Fiber for Keyring {
    type Error = WireError;

    fn name(&self) -> &str {
        "keyring"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<FetchManifest>(), CapId::of::<ColorChoice>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let color = *caps.inject::<ColorChoice>(self.name())?;
        if let Some(verifier) = verifier(caps.inject::<FetchManifest>(self.name())?, color) {
            caps.provide(verifier)?;
        }
        Ok(())
    }
}

fn verifier(manifest: &FetchManifest, color: ColorChoice) -> Option<Arc<dyn SignatureVerifier>> {
    if manifest
        .binpkgs
        .iter()
        .all(|b| b.signature == SignaturePolicy::Ignore)
    {
        return None;
    }
    load_verifier(manifest.settings.gpg_dir.as_deref(), color)
}

fn load_verifier(
    gpg_dir: Option<&std::path::Path>,
    color: ColorChoice,
) -> Option<Arc<dyn SignatureVerifier>> {
    let warn = Style::for_stderr(color).paint("33;1", "warning:");
    let Some(home) = gpg_dir else {
        eprintln!("mortis: {warn} no gpg_dir; signed binpkgs cannot be verified");
        return None;
    };
    match load_keyblocks(home).and_then(PgpVerifier::from_keyblocks) {
        Ok(verifier) => Some(Arc::new(verifier)),
        Err(err) => {
            eprintln!(
                "mortis: {warn} binpkg signing keys unavailable in {}: {err}",
                home.display()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(policy: SignaturePolicy, gpg_dir: Option<&str>) -> FetchManifest {
        let text = include_str!("../tests/fixtures/plans/complete.json");
        let mut m = FetchManifest::from_json(text).unwrap();
        m.binpkgs[0].signature = policy;
        m.settings.gpg_dir = gpg_dir.map(Into::into);
        m
    }

    #[test]
    fn json_output_and_unsigned_plans_degrade_to_no_capabilities() {
        let caps = capabilities(
            manifest(SignaturePolicy::Ignore, Some("/x")),
            Output::Json,
            Verbosity::Normal,
            ColorChoice::Auto,
        )
        .unwrap();
        assert!(caps.optional::<Arc<dyn EventSink>>().is_none());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        assert!(caps.optional::<FetchManifest>().is_some());
    }

    #[test]
    fn missing_keyring_degrades_and_progress_is_provided() {
        let m = manifest(SignaturePolicy::Required, Some("/nonexistent/mortis-gnupg"));
        let caps = capabilities(m, Output::Ndjson, Verbosity::Normal, ColorChoice::Auto).unwrap();
        assert!(caps.optional::<Arc<dyn EventSink>>().is_some());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        let caps = capabilities(
            manifest(SignaturePolicy::IfPresent, None),
            Output::Human,
            Verbosity::Normal,
            ColorChoice::Auto,
        )
        .unwrap();
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
    }

    #[test]
    fn resolve_capabilities_provides_native_resolver() {
        let caps = resolve_capabilities(SolverConfig::default()).unwrap();
        assert!(caps.optional::<SolverEngine>().is_some());
        assert!(caps.optional::<SolverConfig>().is_some());
    }

    #[test]
    fn weave_capabilities_wires_runner_merger_targets_and_sink() {
        let cfg = PortageConfig::default();
        let caps = weave_capabilities(
            &cfg,
            MergeBackend::Portage,
            DashMode::Prune,
            CommandKind::Prune,
            Output::Ndjson,
            Verbosity::Normal,
            ColorChoice::Auto,
            3,
            4,
            false,
            vec!["app-misc/hello".into()],
            vec!["app-misc/old".into()],
        )
        .unwrap();
        assert!(caps.optional::<Arc<dyn BuildRunner>>().is_some());
        assert!(caps.optional::<Arc<dyn MergeProvider>>().is_some());
        assert_eq!(
            caps.optional::<MergeBackend>(),
            Some(&MergeBackend::Portage)
        );
        assert!(caps.optional::<Arc<EmergeLog>>().is_some());
        assert!(caps.optional::<Arc<dyn ExecEventSink>>().is_some());
        assert!(caps.optional::<weave_out::LiveDashboard>().is_none());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        assert_eq!(
            caps.optional::<WorldTargets>().unwrap().0,
            ["app-misc/hello"]
        );
        assert_eq!(
            caps.optional::<WorldDeselect>().unwrap().0,
            ["app-misc/old"]
        );

        let silent = weave_capabilities(
            &cfg,
            MergeBackend::Portage,
            DashMode::Weave,
            CommandKind::Weave,
            Output::Json,
            Verbosity::Normal,
            ColorChoice::Auto,
            1,
            2,
            false,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(silent.optional::<Arc<dyn ExecEventSink>>().is_none());
        assert!(silent.optional::<weave_out::LiveDashboard>().is_none());
        assert!(silent.optional::<WorldDeselect>().is_none());
    }

    #[test]
    fn native_merge_provider_wires_backend_and_orders_after_verifier() {
        use std::path::PathBuf;

        use mortis_exec::{BinpkgMergeTask, StagedBuild};
        use mortis_store::StoreError;

        struct StubVerifier;
        impl SignatureVerifier for StubVerifier {
            fn verify_detached(
                &self,
                _data: &mut dyn std::io::Read,
                _sig: &[u8],
            ) -> Result<(), StoreError> {
                Ok(())
            }

            fn verify_cleartext(&self, _doc: &[u8]) -> Result<Vec<u8>, StoreError> {
                Ok(Vec::new())
            }
        }

        struct StubKeyring;
        impl Fiber for StubKeyring {
            type Error = WireError;
            fn name(&self) -> &str {
                "zzz-stub-keyring"
            }
            fn provides(&self) -> Vec<CapId> {
                vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
            }
            fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
                let v: Arc<dyn SignatureVerifier> = Arc::new(StubVerifier);
                caps.provide(v)?;
                Ok(())
            }
        }

        let mut cfg = PortageConfig::default();
        cfg.features.insert("binpkg-request-signature".to_owned());

        // 1. `weave_capabilities` with `MergeBackend::Native` wires `NativeMergeProvider`
        //    (validated directly via its in-process `PORTAGE_BUILDDIR` guard, no Python).
        let caps = weave_capabilities(
            &cfg,
            MergeBackend::Native,
            DashMode::Weave,
            CommandKind::Weave,
            Output::Json,
            Verbosity::Normal,
            ColorChoice::Auto,
            1,
            1,
            false,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(caps.optional::<MergeBackend>(), Some(&MergeBackend::Native));
        let merger = caps.inject::<Arc<dyn MergeProvider>>("test").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(merger.merge_ebuild(&StagedBuild {
                cpv: "app-misc/hello-1.0".into(),
                slot: "0".into(),
                ebuild_path: PathBuf::from("/nonexistent.ebuild"),
                image_dir: None,
                build_dir: None,
                log_path: None,
                elapsed_ms: 0,
            }))
            .unwrap_err();
        assert!(
            err.to_string().contains("PORTAGE_BUILDDIR"),
            "expected NativeMergeProvider guard, got: {err}"
        );

        // 2. Even when the keyring fiber sorts lexicographically AFTER `weave-merge-provider`
        //    and appears second in the input slice, `WeaveMergeProvider::optional` guarantees
        //    the verifier is injected before `NativeMergeProvider` is built.
        let mut ordered = Capabilities::default();
        ordered.provide(MergeBackend::Native).unwrap();
        ordered.provide(cfg).unwrap();
        weave::<WireError>(&mut ordered, &[&WeaveMergeProvider, &StubKeyring]).unwrap();
        let merger_with_v = ordered.inject::<Arc<dyn MergeProvider>>("test").unwrap();
        let bin_err = rt
            .block_on(merger_with_v.merge_binpkg(&BinpkgMergeTask {
                cpv: "app-misc/hello-1.0".into(),
                slot: "0".into(),
                pkg_path: PathBuf::from("/nonexistent/hello-1.0.gpkg.tar"),
                build_id: None,
                repo: None,
                binhost: None,
            }))
            .unwrap_err()
            .to_string();
        assert!(
            !bin_err.contains("no OpenPGP keyring loaded"),
            "NativeMergeProvider did not receive optional SignatureVerifier: {bin_err}"
        );
    }

    #[test]
    fn par3_cli_wiring_refreshes_remote_binhost_only_when_getbinpkg_active() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!("mortis-wiring-par3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let body = concat!(
            "VERSION: 0\n",
            "TIMESTAMP: 1700000000\n",
            "TTL: 3600\n\n",
            "CPV: app-misc/remote-demo-1.0\n",
            "SLOT: 0\n",
            "EAPI: 8\n",
            "KEYWORDS: amd64\n",
            "LICENSE: MIT\n",
            "SIZE: 64\n",
            "SHA512: aaaa\n",
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf);
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.write_all(reply.as_bytes());
                }
            }
        });

        let mk_cfg = |sub: &str, feat_getbinpkg: bool| {
            let root = dir.join(sub);
            std::fs::create_dir_all(&root).unwrap();
            let mut cfg = PortageConfig {
                root: root.clone(),
                pkgdir: root.join("pkgdir"),
                binrepos: vec![mortis_store::config::BinrepoConfig {
                    name: "loopback".into(),
                    sync_uri: format!("http://{addr}/amd64"),
                    ..Default::default()
                }],
                ..Default::default()
            };
            if feat_getbinpkg {
                cfg.features.insert("getbinpkg".into());
            }
            cfg.make_conf.insert("no_proxy".into(), "127.0.0.1".into());
            cfg
        };

        let load = |cfg: PortageConfig, req: &ResolveRequest| {
            let overrides =
                refresh_binhosts_phase0(&cfg, req, Verbosity::Quiet, ColorChoice::Never);
            load_solver_data_readonly(cfg, &overrides).unwrap()
        };

        // 1. Without `-g`/`-G` and without `FEATURES="getbinpkg"`: must NOT hit network.
        let req_local = ResolveRequest::default();
        let (data_no_g, _) = load(mk_cfg("no-g", false), &req_local);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(data_no_g.binpkgs.is_empty());

        // 2. With `FEATURES="getbinpkg"` and `request.getbinpkg == false`: MUST refresh and load!
        let (data_feat, _) = load(mk_cfg("feat-g", true), &req_local);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(data_feat.binpkgs.len(), 1);
        assert_eq!(
            data_feat.binpkgs.packages[0].cpv.to_string(),
            "app-misc/remote-demo-1.0"
        );

        // 2b. `FEATURES="getbinpkg"` + explicit `--getbinpkg=n` (H5): must NOT refresh.
        let req_no_g = ResolveRequest {
            binpkg: mortis_plan::BinpkgPolicy {
                no_getbinpkg: true,
                ..Default::default()
            },
            ..ResolveRequest::default()
        };
        let (data_feat_no_g, _) = load(mk_cfg("feat-no-g", true), &req_no_g);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(data_feat_no_g.binpkgs.is_empty());

        // 3. With `-g` (`request.binpkg.getbinpkg == true`): refreshes into `<eroot>/var/cache/edb/binhost/...` and loads it!
        let req_g = ResolveRequest {
            binpkg: mortis_plan::BinpkgPolicy {
                getbinpkg: true,
                ..Default::default()
            },
            ..ResolveRequest::default()
        };
        let (data_g, _) = load(mk_cfg("cli-g", false), &req_g);
        srv.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(data_g.binpkgs.len(), 1);
        assert_eq!(
            data_g.binpkgs.packages[0].cpv.to_string(),
            "app-misc/remote-demo-1.0"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
