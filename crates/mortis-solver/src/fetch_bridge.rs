//! Cordis [`PlanSource`] bridge: converts a solved [`OrderedPlan`] +
//! [`SolverData`] into a `mortis_plan::FetchManifest` matching Portage
//! `fetch()` / `probe.py` semantics (USE-evaluated `SRC_URI`, `->` renames,
//! `mirror://` expansion, EAPI 8 `fetch+`/`mirror+` overrides, `RESTRICT`,
//! Manifest digest verification via Cordis [`EffectPlan`], and remote GPKG
//! paths/mtimes/digests/[`SignaturePolicy`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use mortis_kernel::{Effect, EffectKey, EffectPlan};
use mortis_plan::{
    ActionKind, Binpkg, Digests, Distfile, FetchManifest, PlanError, PlannedAction, ResolvePlan,
    Restrict, SCHEMA_VERSION, Settings, SignaturePolicy,
};
use mortis_pms::{Cpn, Cpv, DepExpr, SrcUriEntry, SrcUriRestrict};
use mortis_store::cache::RepoPkg;
use mortis_store::config::{BinrepoConfig, PortageConfig};
use mortis_store::manifest::parse_manifest;
use mortis_store::packages::{BinpkgEntry, parse_local_binhost_path, validate_remote_packages_uri};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

use crate::dag::OrderedPlan;
use crate::intern::SolvableEntry;
use crate::model::eval_token_expr;
use crate::provider::SolverData;
use crate::updates::ScopedUpdates;

type ManifestDistMap = BTreeMap<String, (u64, Digests)>;
type ManifestCache = HashMap<(String, Cpn), ManifestDistMap>;

#[derive(Debug)]
struct DistfileEffect(Distfile);

impl Effect for DistfileEffect {
    fn key(&self) -> EffectKey {
        EffectKey::new("distfile", &self.0.filename)
    }

    fn same_content(&self, other: &Self) -> bool {
        self.0.size == other.0.size && self.0.digests == other.0.digests
    }

    fn absorb(&mut self, duplicate: Self) {
        for uri in duplicate.0.uris {
            if !self.0.uris.contains(&uri) {
                self.0.uris.push(uri);
            }
        }
        for owner in duplicate.0.owners {
            if !self.0.owners.contains(&owner) {
                self.0.owners.push(owner);
            }
        }
        // Most restrictive flag wins across shared distfile owners.
        self.0.restrict.fetch |= duplicate.0.restrict.fetch;
        self.0.restrict.mirror |= duplicate.0.restrict.mirror;
        self.0.restrict.primaryuri |= duplicate.0.restrict.primaryuri;
    }
}

/// Evaluates `SRC_URI` under `enabled` and collects all referenced local filenames.
pub(crate) fn collect_src_uri_filenames(
    expr: &DepExpr<SrcUriEntry>,
    enabled: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        DepExpr::Item(entry) => {
            out.insert(entry.filename().to_owned());
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_src_uri_filenames(item, enabled, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if enabled.contains(flag) != *negated {
                for item in body {
                    collect_src_uri_filenames(item, enabled, out);
                }
            }
        }
    }
}

/// Reusable planner that builds [`FetchManifest`]s for a whole [`ResolvePlan`]
/// or individual [`PlannedAction`]s from already-loaded [`SolverData`] without
/// re-reading Portage config or re-running SAT resolution.
#[derive(Debug)]
pub struct FetchPlanner<'a> {
    data: &'a SolverData,
    updates: ScopedUpdates,
    evaluator: UseEvaluator,
    repo_locations: HashMap<&'a str, &'a Path>,
    manifest_cache: ManifestCache,
}

impl<'a> FetchPlanner<'a> {
    /// Creates a planner backed by `data` with a shared `Manifest` cache and
    /// pre-indexed [`UseEvaluator`].
    pub fn new(data: &'a SolverData) -> Self {
        let updates = ScopedUpdates::from_config(&data.config);
        let evaluator = UseEvaluator::new(&data.config);
        let repo_locations = data
            .config
            .repos
            .iter()
            .map(|r| (r.name.as_str(), r.location.as_path()))
            .collect();
        Self {
            data,
            updates,
            evaluator,
            repo_locations,
            manifest_cache: HashMap::new(),
        }
    }

    /// Builds a [`FetchManifest`] containing only the distfiles or remote
    /// binpkg required for a single [`PlannedAction`].
    pub fn manifest_for_action(
        &mut self,
        action: &PlannedAction,
    ) -> Result<FetchManifest, PlanError> {
        let mut distfile_plan: EffectPlan<DistfileEffect> = EffectPlan::default();
        let mut binpkgs: Vec<Binpkg> = Vec::new();
        self.collect_action(action, &mut distfile_plan, &mut binpkgs)?;
        Ok(FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: build_settings(&self.data.config),
            distfiles: distfile_plan
                .into_effects()
                .into_iter()
                .map(|e| e.0)
                .collect(),
            binpkgs,
        })
    }

    /// Builds one deduplicated [`FetchManifest`] across all actions in `plan`.
    pub fn manifest_for_plan(&mut self, plan: &ResolvePlan) -> Result<FetchManifest, PlanError> {
        if !plan.is_resolved() {
            let detail = plan
                .conflict
                .as_ref()
                .map(|c| format!("{}\n{}", c.summary, c.explanation))
                .unwrap_or_else(|| "unsatisfiable dependencies".to_owned());
            return Err(PlanError::Source(format!(
                "dependency resolution failed: {detail}"
            )));
        }
        let mut distfile_plan: EffectPlan<DistfileEffect> = EffectPlan::default();
        let mut binpkgs: Vec<Binpkg> = Vec::new();
        for action in &plan.actions {
            self.collect_action(action, &mut distfile_plan, &mut binpkgs)?;
        }
        Ok(FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: build_settings(&self.data.config),
            distfiles: distfile_plan
                .into_effects()
                .into_iter()
                .map(|e| e.0)
                .collect(),
            binpkgs,
        })
    }

    fn collect_action(
        &mut self,
        action: &PlannedAction,
        distfile_plan: &mut EffectPlan<DistfileEffect>,
        binpkgs: &mut Vec<Binpkg>,
    ) -> Result<(), PlanError> {
        match action.kind {
            ActionKind::Uninstall => Ok(()),
            ActionKind::Ebuild => {
                let cpv: Cpv = action.cpv.parse().map_err(|e| {
                    PlanError::Source(format!("invalid CPV '{}' in plan: {e}", action.cpv))
                })?;
                let pkg = self
                    .data
                    .repos
                    .find(&cpv, action.repo.as_deref())
                    .or_else(|| self.data.repos.find(&cpv, None))
                    .ok_or_else(|| {
                        PlanError::Source(format!(
                            "ebuild {} not found in loaded repositories",
                            action.cpv
                        ))
                    })?;
                let enabled = self.evaluator.eval_use(&PkgMeta::from(pkg)).enabled;
                collect_ebuild_distfiles(
                    &self.data.config,
                    pkg,
                    &enabled,
                    &self.repo_locations,
                    &mut self.manifest_cache,
                    distfile_plan,
                )
            }
            ActionKind::Binpkg => {
                let cpv: Cpv = action.cpv.parse().map_err(|e| {
                    PlanError::Source(format!("invalid CPV '{}' in plan: {e}", action.cpv))
                })?;
                let pkg = find_binpkg_for_action(self.data, &self.updates, &cpv, action)
                    .ok_or_else(|| {
                        PlanError::Source(format!(
                            "binary package {} not found in loaded binpkg index",
                            action.cpv
                        ))
                    })?;
                if pkg.is_remote {
                    binpkgs.push(build_remote_binpkg(&self.data.config, pkg)?);
                }
                Ok(())
            }
        }
    }
}

fn find_binpkg_for_action<'a>(
    data: &'a SolverData,
    updates: &ScopedUpdates,
    cpv: &Cpv,
    action: &PlannedAction,
) -> Option<&'a BinpkgEntry> {
    // D-12: honor explicit `is_remote_binpkg` and `binhost` from `PlannedAction`
    // (preserving legacy v1 JSON plans where `is_remote_binpkg` defaulted to
    // false while `download_size > 0`), and match post-updates effective
    // `(Cpv, Slot)` so `profiles/updates`-moved binpkgs are found cleanly.
    let explicit_remote = action.is_remote_binpkg || action.binhost.is_some();
    let legacy_remote_hint = !explicit_remote && action.download_size > 0;
    let want_remote = explicit_remote || legacy_remote_hint;

    let matches_entry = |p: &BinpkgEntry| -> bool {
        let (eff_cpv, eff_slot) = if updates.is_empty() {
            (Cow::Borrowed(&p.cpv), Cow::Borrowed(&p.slot))
        } else {
            let (c, s) = updates.effective_binpkg_cpv_slot(p);
            (Cow::Owned(c), Cow::Owned(s))
        };
        if eff_cpv.as_ref() != cpv || eff_slot.slot != action.slot || p.build_id != action.build_id
        {
            return false;
        }
        if action
            .repo
            .as_deref()
            .is_some_and(|r| !p.repo.is_empty() && p.repo != r)
        {
            return false;
        }
        if action
            .binhost
            .as_deref()
            .is_some_and(|bh| p.binhost.as_deref() != Some(bh))
        {
            return false;
        }
        if explicit_remote && !p.is_remote {
            return false;
        }
        if !want_remote && p.is_remote {
            return false;
        }
        true
    };

    let mut matches: Vec<&BinpkgEntry> = if updates.is_empty() {
        data.binpkgs
            .get(&cpv.cpn())
            .filter(|p| matches_entry(p))
            .collect()
    } else {
        data.binpkgs
            .packages
            .iter()
            .filter(|p| matches_entry(p))
            .collect()
    };
    if matches.is_empty() {
        return None;
    }
    matches.sort_by_key(|p| {
        let use_mismatch = action
            .use_flags
            .iter()
            .any(|u| !u.removed && u.enabled != p.use_enabled.contains(&u.name));
        let remote_mismatch = p.is_remote != want_remote;
        let binhost_mismatch = p.binhost != action.binhost;
        let repo_mismatch = action.repo.as_deref().is_some_and(|r| p.repo != r);
        (
            remote_mismatch,
            binhost_mismatch,
            use_mismatch,
            repo_mismatch,
        )
    });
    matches.into_iter().next()
}

/// Builds a [`FetchManifest`] from a resolved [`OrderedPlan`] and [`SolverData`].
pub(crate) fn build_fetch_manifest(
    data: &SolverData,
    plan: &OrderedPlan,
) -> Result<FetchManifest, PlanError> {
    let mut distfile_plan: EffectPlan<DistfileEffect> = EffectPlan::default();
    let mut binpkgs: Vec<Binpkg> = Vec::new();
    let mut manifest_cache: ManifestCache = HashMap::new();
    let repo_locations: HashMap<&str, &Path> = data
        .config
        .repos
        .iter()
        .map(|r| (r.name.as_str(), r.location.as_path()))
        .collect();

    for (idx, source_opt) in plan.action_sources.iter().enumerate() {
        let Some(source) = source_opt else {
            continue;
        };
        let enabled = &plan.action_enabled_use[idx];
        match *source {
            SolvableEntry::Ebuild { repo_idx, .. } => {
                let pkg = &data.repos.packages[repo_idx];
                collect_ebuild_distfiles(
                    &data.config,
                    pkg,
                    enabled,
                    &repo_locations,
                    &mut manifest_cache,
                    &mut distfile_plan,
                )?;
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                let pkg = &data.binpkgs.packages[binpkg_idx];
                if pkg.is_remote {
                    binpkgs.push(build_remote_binpkg(&data.config, pkg)?);
                }
            }
            SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => {}
        }
    }

    let distfiles: Vec<Distfile> = distfile_plan
        .into_effects()
        .into_iter()
        .map(|e| e.0)
        .collect();

    Ok(FetchManifest {
        schema_version: SCHEMA_VERSION,
        settings: build_settings(&data.config),
        distfiles,
        binpkgs,
    })
}

fn build_settings(config: &PortageConfig) -> Settings {
    let filter_urls = |list: &[String]| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for m in list {
            if m.contains("://") {
                let trimmed = m.trim_end_matches('/').to_owned();
                if seen.insert(trimmed.clone()) {
                    out.push(trimmed);
                }
            }
        }
        out
    };
    Settings {
        distdir: config.distdir.clone(),
        pkgdir: config.pkgdir.clone(),
        mirrors: filter_urls(&config.gentoo_mirrors),
        local_mirrors: filter_urls(&config.local_mirrors),
        gpg_dir: config.gpg_dir.clone(),
        ro_distdirs: config.effective_ro_distdirs(),
    }
}

fn collect_ebuild_distfiles(
    config: &PortageConfig,
    pkg: &RepoPkg,
    enabled: &BTreeSet<String>,
    repo_locations: &HashMap<&str, &Path>,
    manifest_cache: &mut ManifestCache,
    plan: &mut EffectPlan<DistfileEffect>,
) -> Result<(), PlanError> {
    if pkg.src_uri.trim().is_empty() {
        return Ok(());
    }
    let expr = pkg
        .parse_src_uri()
        .map_err(|e| PlanError::Source(format!("invalid SRC_URI for {}: {e}", pkg.cpv)))?;
    let mut by_file: Vec<(String, Vec<SrcUriEntry>)> = Vec::new();
    let mut file_pos: HashMap<String, usize> = HashMap::new();
    gather_src_uri_entries(&expr, enabled, &mut by_file, &mut file_pos);
    if by_file.is_empty() {
        return Ok(());
    }

    let cache_key = (pkg.repo.clone(), pkg.cpn.clone());
    let digests_map = manifest_cache.entry(cache_key).or_insert_with(|| {
        let Some(repo_loc) = repo_locations.get(pkg.repo.as_str()) else {
            return BTreeMap::new();
        };
        let mpath = repo_loc
            .join(&pkg.cpn.category)
            .join(&pkg.cpn.package)
            .join("Manifest");
        let Ok(text) = fs::read_to_string(&mpath) else {
            return BTreeMap::new();
        };
        parse_manifest(&text)
            .into_iter()
            .map(|d| (d.filename, (d.size, d.digests)))
            .collect()
    });

    let restrict_tokens = eval_token_expr(&pkg.restrict, enabled);
    let owner = format!("{}::{}", pkg.cpv, pkg.repo);

    for (filename, entries) in by_file {
        let (uris, restrict) = expand_file_uris(&entries, &restrict_tokens, config);
        let (size, digests) = digests_map
            .get(&filename)
            .map(|(s, d)| (Some(*s), d.clone()))
            .unwrap_or((None, Digests::new()));
        let distfile = Distfile {
            filename,
            size,
            digests,
            uris,
            restrict,
            owners: vec![owner.clone()],
        };
        plan.insert(&owner, DistfileEffect(distfile))
            .map_err(|coll| PlanError::Source(coll.to_string()))?;
    }
    Ok(())
}

fn gather_src_uri_entries(
    expr: &DepExpr<SrcUriEntry>,
    enabled: &BTreeSet<String>,
    by_file: &mut Vec<(String, Vec<SrcUriEntry>)>,
    file_pos: &mut HashMap<String, usize>,
) {
    match expr {
        DepExpr::Item(entry) => {
            let name = entry.filename().to_owned();
            if let Some(&pos) = file_pos.get(&name) {
                by_file[pos].1.push(entry.clone());
            } else {
                let pos = by_file.len();
                file_pos.insert(name.clone(), pos);
                by_file.push((name, vec![entry.clone()]));
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                gather_src_uri_entries(item, enabled, by_file, file_pos);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if enabled.contains(flag) != *negated {
                for item in body {
                    gather_src_uri_entries(item, enabled, by_file, file_pos);
                }
            }
        }
    }
}

/// Exact Portage `fetch()` / `probe.py:_file_uris` URI ordering & `RESTRICT`
/// calculation for one distfile.
fn expand_file_uris(
    entries: &[SrcUriEntry],
    restrict_tokens: &BTreeSet<String>,
    config: &PortageConfig,
) -> (Vec<String>, Restrict) {
    let rfetch = restrict_tokens.contains("fetch");
    let rmirror = restrict_tokens.contains("mirror") || restrict_tokens.contains("nomirror");
    let override_mirror = entries
        .first()
        .is_some_and(|e| e.restrict == Some(SrcUriRestrict::Mirror));
    let no_mirror = (rfetch || rmirror) && !override_mirror;
    let force_mirror = config.features.contains("force-mirror") && !rmirror;

    let mut expanded: Vec<String> = Vec::new();
    let mut primary: Vec<String> = Vec::new();
    let mut third: Vec<String> = Vec::new();
    let mut fetch_override = false;

    for entry in entries {
        let has_override = entry.restrict.is_some();
        if has_override {
            fetch_override = true;
        }
        if let Some(rest) = entry.url.strip_prefix("mirror://") {
            let Some((name, path)) = rest.split_once('/') else {
                continue;
            };
            if let Some(custom) = config.custom_mirrors.get(name) {
                for m in custom {
                    expanded.push(format!("{}/{}", m.trim_end_matches('/'), path));
                }
            }
            if let Some(tp) = config.thirdparty_mirrors.get(name) {
                for m in tp {
                    let url = format!("{}/{}", m.trim_end_matches('/'), path);
                    expanded.push(url.clone());
                    third.push(url);
                }
            }
        } else if entry.url.contains("://") && !((rfetch && !has_override) || force_mirror) {
            primary.push(entry.url.clone());
        }
    }

    // Portage fetch() tries primary URIs in reverse SRC_URI order.
    primary.reverse();
    primary.extend(third);

    let primaryuri = restrict_tokens.contains("primaryuri");
    let raw_ordered = if primaryuri {
        primary.into_iter().chain(expanded)
    } else {
        expanded.into_iter().chain(primary)
    };
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    for u in raw_ordered {
        if seen.insert(u.clone()) {
            ordered.push(u);
        }
    }

    let restrict = Restrict {
        fetch: rfetch && !fetch_override,
        mirror: no_mirror,
        primaryuri,
    };
    (ordered, restrict)
}

fn build_remote_binpkg(config: &PortageConfig, pkg: &BinpkgEntry) -> Result<Binpkg, PlanError> {
    let raw_base_uri = pkg
        .base_uri
        .as_deref()
        .ok_or_else(|| PlanError::Source(format!("remote binpkg {} missing base URI", pkg.cpv)))?;
    let binrepo: Option<&BinrepoConfig> = pkg
        .binhost
        .as_deref()
        .and_then(|name| config.binrepos.iter().find(|b| b.name == name));
    let sync_uri = binrepo.map(|b| b.sync_uri.as_str());
    let (validated_base_uri, uri_cross_origin) =
        validate_remote_packages_uri(raw_base_uri, sync_uri).map_err(|e| {
            PlanError::Source(format!("invalid remote binpkg URI for {}: {e}", pkg.cpv))
        })?;
    let rel_str = pkg.path.to_string_lossy();
    let remote_uri = if let Some(local_base) = parse_local_binhost_path(&validated_base_uri) {
        if pkg.path.as_os_str().is_empty()
            || !pkg
                .path
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            return Err(PlanError::Source(format!(
                "invalid local binpkg relative path for {}: {}",
                pkg.cpv,
                pkg.path.display()
            )));
        }
        format!("file://{}", local_base.join(&pkg.path).display())
    } else {
        format!(
            "{}/{}",
            validated_base_uri.trim_end_matches('/'),
            rel_str.trim_start_matches('/')
        )
    };

    let (dest_path, base_dir) = if let Some(loc) = binrepo.and_then(|b| b.location.as_ref()) {
        // binrepos.conf `location`: relative `<PATH>` under explicit `base_dir`.
        (pkg.path.clone(), Some(loc.clone()))
    } else {
        // PORTAGE_BINHOST: relative to PKGDIR (Portage `bintree._allocate_filename{,_multi}`).
        (allocate_pkgdir_path(config, pkg, &rel_str)?, None)
    };

    let signature = resolve_signature_policy(&config.features, pkg.verify_signature);

    Ok(Binpkg {
        cpv: pkg.cpv.to_string(),
        build_id: pkg.build_id,
        binhost: pkg.binhost.clone().unwrap_or_else(|| "binhost".to_owned()),
        uris: vec![remote_uri],
        path: dest_path,
        base_dir,
        size: pkg.size,
        digests: pkg.digests.clone(),
        signature,
        mtime: pkg.mtime,
        cross_origin: pkg.cross_origin_uri || uri_cross_origin,
    })
}

/// Allocates a PKGDIR-relative destination path mirroring Portage's
/// `bintree._allocate_filename{,_multi}` (`probe.py:_pkgdir_path`):
/// - Without `FEATURES=binpkg-multi-instance`: `<cpv>.<tbz2|gpkg.tar>`.
/// - With `FEATURES=binpkg-multi-instance`: `<cat>/<pkg>/<pf>-<build_id>.<xpak|gpkg.tar>`,
///   idempotently reusing an existing file with matching `(SIZE, MTIME)` and
///   bumping `build_id` past collisions.
fn allocate_pkgdir_path(
    config: &PortageConfig,
    pkg: &BinpkgEntry,
    remote_rel: &str,
) -> Result<PathBuf, PlanError> {
    let is_xpak = remote_rel.ends_with(".tbz2") || remote_rel.ends_with(".xpak");
    if !config.features.contains("binpkg-multi-instance") {
        let ext = if is_xpak { ".tbz2" } else { ".gpkg.tar" };
        return Ok(PathBuf::from(format!("{}{ext}", pkg.cpv)));
    }

    let suffix = if is_xpak { "xpak" } else { "gpkg.tar" };
    // D-12: propagate any non-NotFound I/O error (e.g. PermissionDenied,
    // NotADirectory) immediately instead of spinning forever on `bid += 1`.
    let check_free = |abs: &Path| -> Result<bool, PlanError> {
        match fs::metadata(abs) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(PlanError::Source(format!(
                "cannot inspect PKGDIR path {}: {e}",
                abs.display()
            ))),
            Ok(meta) => Ok(pkg.size == Some(meta.len()) && pkg.mtime == Some(meta.mtime())),
        }
    };

    let cp_dir = pkg.cpv.cp();
    let pf = pkg.cpv.pf();
    if let Some(bid) = pkg.build_id.filter(|&b| b > 0) {
        let candidate = PathBuf::from(format!("{cp_dir}/{pf}-{bid}.{suffix}"));
        if check_free(&config.pkgdir.join(&candidate))? {
            return Ok(candidate);
        }
    }

    let mut max_bid = pkg.build_id.unwrap_or(0);
    let prefix = format!("{pf}-");
    let dot_suffix = format!(".{suffix}");
    let cp_abs = config.pkgdir.join(&cp_dir);
    match fs::read_dir(&cp_abs) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(mid) = s
                    .strip_prefix(&prefix)
                    .and_then(|r| r.strip_suffix(&dot_suffix))
                    && let Ok(n) = mid.parse::<u64>()
                {
                    max_bid = max_bid.max(n);
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(PlanError::Source(format!(
                "cannot read PKGDIR directory {}: {e}",
                cp_abs.display()
            )));
        }
    }

    let mut bid = max_bid
        .checked_add(1)
        .ok_or_else(|| PlanError::Source(format!("PKGDIR build_id overflow for {}", pkg.cpv)))?;
    loop {
        let candidate = PathBuf::from(format!("{cp_dir}/{pf}-{bid}.{suffix}"));
        if check_free(&config.pkgdir.join(&candidate))? {
            return Ok(candidate);
        }
        bid = bid.checked_add(1).ok_or_else(|| {
            PlanError::Source(format!("PKGDIR build_id overflow for {}", pkg.cpv))
        })?;
    }
}

/// Precedence matches Portage `gpkg.__init__` / `probe.py:_signature_policy`:
/// `binpkg-request-signature` > `binpkg-ignore-signature` > binrepo `verify-signature`.
fn resolve_signature_policy(
    features: &BTreeSet<String>,
    repo_verify: Option<bool>,
) -> SignaturePolicy {
    if features.contains("binpkg-request-signature") {
        SignaturePolicy::Required
    } else if features.contains("binpkg-ignore-signature") {
        SignaturePolicy::Ignore
    } else {
        match repo_verify {
            Some(true) => SignaturePolicy::Required,
            Some(false) => SignaturePolicy::Ignore,
            None => SignaturePolicy::IfPresent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binpkg(binhost: &str, base_uri: &str, path: &str) -> BinpkgEntry {
        BinpkgEntry {
            cpv: "app-misc/demo-1.0".parse().unwrap(),
            cpn: "app-misc/demo".parse().unwrap(),
            slot: "0".parse().unwrap(),
            build_id: Some(1),
            build_time: 1_700_000_000,
            mtime: Some(1_700_000_000),
            size: Some(42),
            digests: Digests::new(),
            path: PathBuf::from(path),
            base_uri: Some(base_uri.into()),
            cross_origin_uri: false,
            binhost: Some(binhost.into()),
            is_remote: true,
            verify_signature: None,
            chost: None,
            repo: "gentoo".into(),
            eapi: "8".into(),
            keywords: Vec::new(),
            iuse: Vec::new(),
            iuse_effective: None,
            use_enabled: BTreeSet::new(),
            rdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            depend: String::new(),
            bdepend: String::new(),
            license: "MIT".into(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
        }
    }

    #[test]
    fn local_file_and_bare_path_binhosts_normalize_to_file_uri_and_reject_traversal() {
        let mut cfg = PortageConfig {
            pkgdir: PathBuf::from("/var/cache/binpkgs"),
            ..Default::default()
        };
        cfg.binrepos.push(BinrepoConfig {
            name: "local-uri".into(),
            sync_uri: "file:///srv/binhost".into(),
            ..Default::default()
        });
        cfg.binrepos.push(BinrepoConfig {
            name: "local-bare".into(),
            sync_uri: "/mnt/shared-binhost".into(),
            ..Default::default()
        });
        cfg.binrepos.push(BinrepoConfig {
            name: "https-repo".into(),
            sync_uri: "https://binhost.example/pkgs".into(),
            ..Default::default()
        });

        let p_file = sample_binpkg(
            "local-uri",
            "file:///srv/binhost",
            "app-misc/demo/demo-1.0-1.gpkg.tar",
        );
        let b_file = build_remote_binpkg(&cfg, &p_file).unwrap();
        assert_eq!(
            b_file.uris,
            ["file:///srv/binhost/app-misc/demo/demo-1.0-1.gpkg.tar"]
        );
        assert!(!b_file.cross_origin);

        let p_bare = sample_binpkg(
            "local-bare",
            "/mnt/shared-binhost",
            "app-misc/demo/demo-1.0-1.gpkg.tar",
        );
        let b_bare = build_remote_binpkg(&cfg, &p_bare).unwrap();
        assert_eq!(
            b_bare.uris,
            ["file:///mnt/shared-binhost/app-misc/demo/demo-1.0-1.gpkg.tar"]
        );
        assert!(!b_bare.cross_origin);

        // Traversal in local binpkg relative PATH fails closed.
        let p_trav = sample_binpkg("local-uri", "file:///srv/binhost", "../../etc/passwd");
        let err = build_remote_binpkg(&cfg, &p_trav).unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid local binpkg relative path")
        );

        // SEC-7: HTTP(S) binhost index cannot redirect to file://.
        let p_sec7 = sample_binpkg(
            "https-repo",
            "file:///etc",
            "app-misc/demo/demo-1.0-1.gpkg.tar",
        );
        assert!(build_remote_binpkg(&cfg, &p_sec7).is_err());
    }
}
