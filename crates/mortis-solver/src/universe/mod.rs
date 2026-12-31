//! Unified read-only [`PortageUniverse`] gate projection (`PROJ-01..05`).
//!
//! Projects a [`ResolveSnapshot`] (or borrowed store parts for lightweight
//! query callers) once into a canonical effective view shared by SAT
//! (`PortageProvider`), `depclean`, `why`, `why_all`, and `deps_tree`:
//! - `PROJ-01`: `profiles/updates` (`ScopedUpdates`) applied uniformly while
//!   preserving `physical_cpv` for VDB/merge/fetch disk lookups.
//! - `PROJ-02`: Single `--dynamic-deps=y` live `*DEPEND + EAPI + KEYWORDS`
//!   overlay with in-place `:=` substitution (`dynamic::substitute_live_pkg_deps`).
//! - `PROJ-03`: Single `effective_vdb_use` / `compute_built_use_sets`
//!   recomputing `iuse_effective = profile_iuse_effective ∪ explicit_IUSE ∪
//!   (EAPI >= 5 ? built_USE : pre5_implicit)` uniformly across SAT, `depclean`,
//!   `BROOT`, `deps_tree`, and binpkgs.
//! - `PROJ-04`: Host [`BrootResolver`] constructed purely from
//!   `snap.broot_vdb.as_ref()` (zero disk I/O in Phase 1).
//! - `PROJ-05`: Shared [`UseEvaluator`] compiled once, with `depclean`
//!   visibility delegated strictly to `policy::visibility::eval_visibility`.

pub(crate) mod dynamic;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::LazyLock;

use mortis_pms::{Cpn, Cpv, IuseEntry, Keyword, Slot};
use mortis_store::cache::{RepoIndex, RepoPkg};
use mortis_store::config::PortageConfig;
use mortis_store::packages::{BinpkgIndex, merge_packages_header_iuse_vars};
use mortis_store::snapshot::{ElfLinkageSnapshot, ResolveSnapshot};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::VdbIndex;

pub(crate) use self::dynamic::{SubstitutedDeps, load_vdb_repo_index, substitute_live_pkg_deps};
use crate::model::DepClass;
use crate::policy::routing::parse_eapi_num;
use crate::policy::visibility::{
    EbuildVisibilityInput, VdbVisibilityInput, VisibilityCtx, VisibilityMode, VisibilityTarget,
    eapi_pre5_implicit_flag, eval_visibility,
};
use crate::provider::broot::{BrootResolver, broot_eroot};
use crate::provider::exclude::accept_chosts_from_config;
use crate::provider::host_arch_from_config;
use crate::updates::{
    ScopedUpdates, binpkg_indices_for_effective_cpn, build_effective_binpkg_index,
    build_effective_vdb_index, canonical_vdb_idx, vdb_indices_for_effective_cpn,
};

static EMPTY_BINPKGS: LazyLock<BinpkgIndex> = LazyLock::new(BinpkgIndex::default);

/// Projection flags for [`PortageUniverse`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UniverseOptions {
    /// Propagate binhost `Packages` header implicit IUSE / `USE_EXPAND*` / `ARCH`
    /// into [`UseEvaluator`] (Portage `--usepkgonly` `_propagate_config`).
    pub(crate) propagate_binpkg_header: bool,
    /// Enable `--dynamic-deps=y` live `*DEPEND + EAPI + KEYWORDS` overlay (`PROJ-02`).
    pub(crate) dynamic_deps: bool,
}

/// Effective `IUSE` / `IUSE_EFFECTIVE` / enabled `USE` for an installed VDB
/// package (`PROJ-03`, Portage `portage.dbapi` bug #640318).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VdbEffectiveUse {
    pub(crate) iuse: BTreeSet<String>,
    pub(crate) iuse_effective: BTreeSet<String>,
    pub(crate) enabled: BTreeSet<String>,
}

/// Portage 3-tier installed-package visibility for VDB `depclean` / `why`
/// (`VIS-01`, `VIS-03..07`, Portage `depgraph._select_pkg_from_installed` /
/// `Package.masks` / `_dep_check_composite_db._visible`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VdbVisibility {
    /// Tier 1 (`VisibilityMode::Sat`): supported EAPI, not masked, accepted license.
    pub(crate) hard_visible: bool,
    /// Tier 2 (`VisibilityMode::VdbNoMasks`): tier 1 plus `CHOST`, `KEYWORDS`,
    /// `PROPERTIES`, and `RESTRICT`.
    pub(crate) no_masks: bool,
    /// Tier 3 (`VisibilityMode::RepoVisibleOnly`): exact-CPV visible repo ebuild
    /// exists (including `VIS-07` PMS syntax & IUSE checks).
    pub(crate) equiv_ebuild_visible: bool,
}

impl VdbVisibility {
    /// Monotone 0..=3 rank matching Portage `_select_pkg_from_installed`.
    pub(crate) const fn rank_tier(self) -> u8 {
        if !self.hard_visible {
            0
        } else if !self.no_masks {
            1
        } else if !self.equiv_ebuild_visible {
            2
        } else {
            3
        }
    }

    /// Matches Portage `_dep_check_composite_db._visible` in `depclean` mode:
    /// visible when `not pkg.masks` or a visible equivalent repo ebuild exists.
    pub(crate) const fn is_anyof_visible(self) -> bool {
        self.no_masks || (self.hard_visible && self.equiv_ebuild_visible)
    }
}

/// Single canonical Phase-1 universe projection over a read-only snapshot
/// (`PROJ-01..05`). Zero disk, network, or subprocess I/O.
#[derive(Debug)]
pub(crate) struct PortageUniverse<'a> {
    pub(crate) config: &'a PortageConfig,
    pub(crate) repos: &'a RepoIndex,
    pub(crate) vdb: &'a VdbIndex,
    pub(crate) binpkgs: &'a BinpkgIndex,
    pub(crate) user_patch_digests: Option<&'a BTreeMap<(Cpv, String), String>>,
    pub(crate) elf_linkage: Option<&'a ElfLinkageSnapshot>,
    pub(crate) evaluator: UseEvaluator,
    pub(crate) host_arch: Option<String>,
    pub(crate) updates: ScopedUpdates,
    pub(crate) vdb_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    pub(crate) binpkg_effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
    pub(crate) repo_priorities: HashMap<String, i32>,
    pub(crate) binrepo_priorities: HashMap<String, i32>,
    pub(crate) provided_cpvs: Vec<Cpv>,
    pub(crate) accept_chosts: Vec<String>,
    pub(crate) broot: Option<BrootResolver<'a>>,
    pub(crate) dynamic_deps: bool,
    dynamic_vdb_cache: RefCell<HashMap<usize, Option<Rc<SubstitutedDeps>>>>,
    vdb_use_cache: RefCell<HashMap<usize, Rc<VdbEffectiveUse>>>,
    repo_visible_cache: RefCell<HashMap<usize, bool>>,
}

impl<'a> PortageUniverse<'a> {
    /// Builds the canonical [`PortageUniverse`] from an immutable
    /// [`ResolveSnapshot`] (`PROJ-01..05`, zero I/O).
    pub(crate) fn from_snapshot(snap: &'a ResolveSnapshot, opts: UniverseOptions) -> Self {
        Self::from_parts(
            &snap.config,
            &snap.repos,
            &snap.vdb,
            snap.broot_vdb.as_ref(),
            &snap.binpkgs,
            Some(&snap.user_patch_digests),
            snap.elf_linkage.as_ref(),
            opts,
        )
    }

    /// Lightweight borrowing constructor for query callers (`why`, `why_all`,
    /// `deps_tree`) that already hold references to store indexes without
    /// cloning into a [`ResolveSnapshot`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        config: &'a PortageConfig,
        repos: &'a RepoIndex,
        vdb: &'a VdbIndex,
        broot_vdb: Option<&'a VdbIndex>,
        binpkgs: &'a BinpkgIndex,
        user_patch_digests: Option<&'a BTreeMap<(Cpv, String), String>>,
        elf_linkage: Option<&'a ElfLinkageSnapshot>,
        opts: UniverseOptions,
    ) -> Self {
        let (evaluator, host_arch) =
            if opts.propagate_binpkg_header && !binpkgs.propagated_header.is_empty() {
                let mut cfg = config.clone();
                merge_packages_header_iuse_vars(&binpkgs.propagated_header, &mut cfg.vars);
                let arch = host_arch_from_config(&cfg).map(str::to_owned);
                (UseEvaluator::new(&cfg), arch)
            } else {
                (
                    UseEvaluator::new(config),
                    host_arch_from_config(config).map(str::to_owned),
                )
            };

        let updates = ScopedUpdates::from_config(config);
        let global_updates = updates.for_repo(None);
        let provided_cpvs: Vec<Cpv> = config
            .package_provided
            .iter()
            .filter_map(|s| s.parse::<Cpv>().ok())
            .map(|cpv| global_updates.rewrite_cpv(&cpv))
            .collect();
        let vdb_effective_by_cpn = build_effective_vdb_index(&updates, vdb);
        let binpkg_effective_by_cpn = build_effective_binpkg_index(&updates, binpkgs);
        let repo_priorities = config
            .repos
            .iter()
            .map(|r| (r.name.clone(), r.priority))
            .collect();
        let binrepo_priorities = config
            .binrepos
            .iter()
            .map(|b| (b.name.clone(), b.priority))
            .collect();
        let accept_chosts = accept_chosts_from_config(config);
        let broot = broot_vdb.map(|bv| BrootResolver::new(broot_eroot(config), bv, &updates));

        Self {
            config,
            repos,
            vdb,
            binpkgs,
            user_patch_digests,
            elf_linkage,
            evaluator,
            host_arch,
            updates,
            vdb_effective_by_cpn,
            binpkg_effective_by_cpn,
            repo_priorities,
            binrepo_priorities,
            provided_cpvs,
            accept_chosts,
            broot,
            dynamic_deps: opts.dynamic_deps,
            dynamic_vdb_cache: RefCell::new(HashMap::new()),
            vdb_use_cache: RefCell::new(HashMap::new()),
            repo_visible_cache: RefCell::new(HashMap::new()),
        }
    }

    /// Borrowing constructor for query callers without binary packages.
    pub(crate) fn from_config_repos_vdb(
        config: &'a PortageConfig,
        repos: &'a RepoIndex,
        vdb: &'a VdbIndex,
        elf_linkage: Option<&'a ElfLinkageSnapshot>,
        dynamic_deps: bool,
    ) -> Self {
        Self::from_parts(
            config,
            repos,
            vdb,
            None,
            &EMPTY_BINPKGS,
            None,
            elf_linkage,
            UniverseOptions {
                propagate_binpkg_header: false,
                dynamic_deps,
            },
        )
    }

    /// Returns `true` when cross-root host `BROOT` resolution is active (`PROJ-04`).
    pub(crate) fn is_cross_root(&self) -> bool {
        self.broot.is_some()
    }

    /// Returns the host `BROOT` resolver when cross-root mode is active (`PROJ-04`).
    pub(crate) fn broot(&self) -> Option<&BrootResolver<'a>> {
        self.broot.as_ref()
    }

    /// Returns VDB indices matching effective (post-`profiles/updates`) `cpn` (`PROJ-01`).
    pub(crate) fn vdb_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        vdb_indices_for_effective_cpn(self.vdb, self.vdb_effective_by_cpn.as_ref(), cpn)
    }

    /// Returns binpkg indices matching effective (post-`profiles/updates`) `cpn` (`PROJ-01`).
    pub(crate) fn binpkg_indices_for_cpn(&self, cpn: &Cpn) -> &[usize] {
        binpkg_indices_for_effective_cpn(self.binpkgs, self.binpkg_effective_by_cpn.as_ref(), cpn)
    }

    /// Returns the single canonical VDB index for effective `(cpn, slot)` (`PROJ-01`).
    pub(crate) fn canonical_vdb_idx(&self, cpn: &Cpn, slot: &str) -> Option<usize> {
        canonical_vdb_idx(
            self.vdb,
            &self.updates,
            self.vdb_effective_by_cpn.as_ref(),
            cpn,
            slot,
        )
    }

    /// Returns post-`profiles/updates` `(effective_cpv, effective_slot)` for
    /// `vdb.packages[vdb_idx]`, preserving `vdb.packages[vdb_idx].cpv` as
    /// `physical_cpv` (`PROJ-01`).
    pub(crate) fn effective_vdb_cpv_slot(&self, vdb_idx: usize) -> (Cpv, Slot) {
        self.updates
            .effective_vdb_cpv_slot(&self.vdb.packages[vdb_idx])
    }

    /// Returns the physical on-disk CPV for `vdb.packages[vdb_idx]` (`PROJ-01`).
    #[allow(dead_code)]
    pub(crate) fn physical_vdb_cpv(&self, vdb_idx: usize) -> &Cpv {
        &self.vdb.packages[vdb_idx].cpv
    }

    /// Looks up the precomputed `USER_PATCHES` SHA-256 digest for `binpkg_idx`
    /// purely from [`ResolveSnapshot::user_patch_digests`] (zero disk I/O).
    pub(crate) fn user_patch_digest(
        &self,
        binpkg_idx: usize,
        eff_cpv: &Cpv,
        eff_slot: &str,
    ) -> &str {
        let Some(map) = self.user_patch_digests else {
            return "";
        };
        if let Some(d) = map.get(&(eff_cpv.clone(), eff_slot.to_owned())) {
            return d.as_str();
        }
        let raw = &self.binpkgs.packages[binpkg_idx];
        map.get(&(raw.cpv.clone(), raw.slot.slot.clone()))
            .map(String::as_str)
            .unwrap_or("")
    }

    /// Lazily computes and memoizes the `--dynamic-deps=y` live ebuild
    /// substitution for `vdb_idx` (`PROJ-02`, zero disk I/O).
    pub(crate) fn dynamic_vdb_deps(&self, vdb_idx: usize) -> Option<Rc<SubstitutedDeps>> {
        if !self.dynamic_deps {
            return None;
        }
        if let Some(cached) = self.dynamic_vdb_cache.borrow().get(&vdb_idx) {
            return cached.clone();
        }
        let vdb = &self.vdb.packages[vdb_idx];
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let (eff_cpv, _) = self.updates.effective_vdb_cpv_slot(vdb);
        let computed = self
            .repos
            .find(&eff_cpv, vdb_repo)
            .and_then(|live| substitute_live_pkg_deps(vdb, live, self.updates.for_repo(vdb_repo)))
            .map(Rc::new);
        self.dynamic_vdb_cache
            .borrow_mut()
            .insert(vdb_idx, computed.clone());
        computed
    }

    /// Returns the effective `EAPI` for `vdb_idx` (with `PROJ-02` dynamic-deps
    /// overlay when active).
    pub(crate) fn vdb_effective_eapi(&self, vdb_idx: usize) -> String {
        self.dynamic_vdb_deps(vdb_idx).map_or_else(
            || self.vdb.packages[vdb_idx].eapi.clone(),
            |s| s.eapi.clone(),
        )
    }

    /// Returns the effective dependency string for `(vdb_idx, class)` (with
    /// `PROJ-02` dynamic-deps overlay when active).
    pub(crate) fn vdb_effective_dep(&self, vdb_idx: usize, class: DepClass) -> String {
        if let Some(sub) = self.dynamic_vdb_deps(vdb_idx) {
            return match class {
                DepClass::Depend => sub.depend.clone(),
                DepClass::Rdepend => sub.rdepend.clone(),
                DepClass::Bdepend => sub.bdepend.clone(),
                DepClass::Idepend => sub.idepend.clone(),
                DepClass::Pdepend => sub.pdepend.clone(),
            };
        }
        let vdb = &self.vdb.packages[vdb_idx];
        match class {
            DepClass::Depend => vdb.depend.clone(),
            DepClass::Rdepend => vdb.rdepend.clone(),
            DepClass::Bdepend => vdb.bdepend.clone(),
            DepClass::Idepend => vdb.idepend.clone(),
            DepClass::Pdepend => vdb.pdepend.clone(),
        }
    }

    /// Single canonical `PROJ-03` built-package `IUSE_EFFECTIVE` / enabled `USE`
    /// recomputation shared across SAT, `depclean`, `deps_tree`, `BROOT`, and
    /// binpkgs — ignores stale on-disk `IUSE_EFFECTIVE` and gates pre-EAPI-5
    /// implicit flags uniformly.
    pub(crate) fn effective_vdb_use(&self, vdb_idx: usize) -> Rc<VdbEffectiveUse> {
        if let Some(cached) = self.vdb_use_cache.borrow().get(&vdb_idx) {
            return Rc::clone(cached);
        }
        let vdb = &self.vdb.packages[vdb_idx];
        let mut eapi_num = parse_eapi_num(&vdb.eapi);
        if eapi_num < 5
            && let Some(sub) = self.dynamic_vdb_deps(vdb_idx)
        {
            eapi_num = parse_eapi_num(&sub.eapi);
        }
        let built = Rc::new(compute_built_use_sets(
            self.config,
            &self.evaluator,
            eapi_num,
            &vdb.iuse,
            &vdb.use_enabled,
        ));
        self.vdb_use_cache
            .borrow_mut()
            .insert(vdb_idx, Rc::clone(&built));
        built
    }

    /// Pure repository ebuild visibility (`VIS-01`, `VIS-03..05`, `VIS-07`),
    /// delegating directly to `policy::visibility::eval_visibility` in
    /// [`VisibilityMode::RepoVisibleOnly`] (Portage `_equiv_ebuild_visible`).
    pub(crate) fn repo_pkg_is_visible(&self, repo_idx: usize) -> bool {
        if let Some(&vis) = self.repo_visible_cache.borrow().get(&repo_idx) {
            return vis;
        }
        let pkg = &self.repos.packages[repo_idx];
        let vis = self.eval_repo_pkg_visible(pkg);
        self.repo_visible_cache.borrow_mut().insert(repo_idx, vis);
        vis
    }

    fn eval_repo_pkg_visible(&self, pkg: &RepoPkg) -> bool {
        let pm = PkgMeta::from(pkg);
        let eff = self.evaluator.eval_use(&pm);
        let vis_ctx = self.pure_visibility_ctx();
        eval_visibility(
            &vis_ctx,
            VisibilityTarget::Ebuild(EbuildVisibilityInput {
                pkg,
                pkg_meta: pm,
                iuse_effective: &eff.iuse_effective,
                enabled: &eff.enabled,
            }),
            VisibilityMode::RepoVisibleOnly,
        )
        .is_visible()
    }

    /// Evaluates Portage 3-tier installed-package visibility (`VIS-01`,
    /// `VIS-03..07`, `PROJ-05`) for `vdb.packages[vdb_idx]` purely in memory
    /// via `policy::visibility::eval_visibility`.
    pub(crate) fn eval_vdb_visibility(&self, vdb_idx: usize) -> VdbVisibility {
        let p = &self.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = self.effective_vdb_cpv_slot(vdb_idx);
        let vdb_use = self.effective_vdb_use(vdb_idx);
        let dyn_sub = self.dynamic_vdb_deps(vdb_idx);
        let (eff_eapi, eff_keywords): (&str, &[Keyword]) = match dyn_sub.as_deref() {
            Some(sub) => (sub.eapi.as_str(), sub.keywords.as_slice()),
            None => (p.eapi.as_str(), p.keywords.as_slice()),
        };
        let repo_opt = (!p.repo.is_empty()).then_some(p.repo.as_str());
        let pm = PkgMeta {
            cpv: &eff_cpv,
            slot: &eff_slot,
            repo: repo_opt,
            eapi: eff_eapi,
            keywords: eff_keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
            build_id: p.build_id,
        };
        let vis_ctx = self.pure_visibility_ctx();
        let hard_visible = eval_visibility(
            &vis_ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: pm,
                raw_eapi: &p.eapi,
                chost: &p.chost,
                enabled: &vdb_use.enabled,
            }),
            VisibilityMode::Sat,
        )
        .is_visible();

        let no_masks = hard_visible
            && eval_visibility(
                &vis_ctx,
                VisibilityTarget::Vdb(VdbVisibilityInput {
                    pkg_meta: PkgMeta {
                        cpv: &eff_cpv,
                        slot: &eff_slot,
                        repo: repo_opt,
                        eapi: eff_eapi,
                        keywords: eff_keywords,
                        iuse: &p.iuse,
                        restrict: &p.restrict,
                        properties: &p.properties,
                        license: &p.license,
                        build_id: p.build_id,
                    },
                    raw_eapi: &p.eapi,
                    chost: &p.chost,
                    enabled: &vdb_use.enabled,
                }),
                VisibilityMode::VdbNoMasks,
            )
            .is_visible();

        // Tier 3 (`_equiv_ebuild_visible`): check same repo first, then any
        // other repo in `self.repos` when absent in the originating repo.
        let equiv_ebuild_visible = self.has_visible_equiv_repo_ebuild(&eff_cpv, repo_opt);

        VdbVisibility {
            hard_visible,
            no_masks,
            equiv_ebuild_visible,
        }
    }

    fn has_visible_equiv_repo_ebuild(&self, eff_cpv: &Cpv, pkg_repo: Option<&str>) -> bool {
        let eff_cpn = eff_cpv.cpn();
        let Some(repo_idxs) = self.repos.by_cpn.get(&eff_cpn) else {
            return false;
        };
        if let Some(repo) = pkg_repo
            && let Some(&ri) = repo_idxs.iter().find(|&&ri| {
                let rp = &self.repos.packages[ri];
                rp.cpv == *eff_cpv && rp.repo == repo
            })
        {
            return self.repo_pkg_is_visible(ri);
        }
        repo_idxs
            .iter()
            .copied()
            .any(|ri| self.repos.packages[ri].cpv == *eff_cpv && self.repo_pkg_is_visible(ri))
    }

    fn pure_visibility_ctx(&self) -> VisibilityCtx<'_> {
        VisibilityCtx {
            config: self.config,
            evaluator: &self.evaluator,
            filters: None,
            accept_chosts: &self.accept_chosts,
            usepkgonly: false,
            changed_slot: false,
            check_binpkg_use: false,
            check_binpkg_changed_deps: false,
        }
    }
}

/// Canonical `PROJ-03` built-package `IUSE_EFFECTIVE` and enabled `USE`
/// recomputation shared across VDB, host `BROOT` VDB, and binary packages:
///
/// `iuse_effective = profile_iuse_effective ∪ explicit_IUSE ∪ (EAPI >= 5 ? built_USE : pre5_implicit_in_built_USE)`
///
/// Always ignores stale on-disk `IUSE_EFFECTIVE`, preserves `enabled ⊆ iuse_effective`,
/// and gates EAPI < 5 implicit flags identically across SAT and `depclean`.
pub(crate) fn compute_built_use_sets(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    eapi_num: u32,
    iuse: &[IuseEntry],
    use_enabled: &BTreeSet<String>,
) -> VdbEffectiveUse {
    let explicit: BTreeSet<String> = iuse.iter().map(|e| e.flag.clone()).collect();
    let mut iuse_effective = evaluator.profile_iuse_effective().clone();
    iuse_effective.extend(explicit.iter().cloned());

    if eapi_num >= 5 {
        iuse_effective.extend(use_enabled.iter().cloned());
        VdbEffectiveUse {
            iuse: explicit,
            iuse_effective,
            enabled: use_enabled.clone(),
        }
    } else {
        iuse_effective.insert("build".to_owned());
        iuse_effective.insert("bootstrap".to_owned());
        if let Some(arch) = config.var("ARCH").map(str::trim).filter(|s| !s.is_empty()) {
            iuse_effective.insert(arch.to_owned());
        }
        let mut enabled = BTreeSet::new();
        for flag in use_enabled {
            if iuse_effective.contains(flag) || eapi_pre5_implicit_flag(config, evaluator, flag) {
                iuse_effective.insert(flag.clone());
                enabled.insert(flag.clone());
            }
        }
        VdbEffectiveUse {
            iuse: explicit,
            iuse_effective,
            enabled,
        }
    }
}
