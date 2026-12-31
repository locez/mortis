//! Deterministic `#[derive(Ord)]` ranking keys (`RANK-01`, `RANK-02`).
//!
//! Replaces multi-branch comparator closures across `candidates.rs`,
//! `resolvo_impl.rs`, `encode.rs`, and `graph_bfs.rs` with named, derived
//! total-order keys (lower key wins).

use std::cmp::{Ordering, Reverse};
use std::collections::HashMap;

use mortis_pms::{Cpn, Version};
use resolvo::SolvableId;

use super::disposition::{BeatsVdbQuery, VdbDisposition};

/// Deterministic binpkg tie-break sub-key inside [`CandidateRankKey`] (`RANK-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BinpkgTiebreak {
    /// Fewer USE mismatches preferred (`0` when `!check_binpkg_use`).
    pub(crate) use_mismatch: usize,
    /// Newer `BUILD_TIME` preferred.
    pub(crate) build_time: Reverse<u64>,
    /// Local (`false`) preferred over remote (`true`).
    pub(crate) is_remote: bool,
    /// Binrepo priority DESC.
    pub(crate) binrepo_priority: Reverse<i32>,
    /// Higher `BUILD_ID` preferred.
    pub(crate) build_id: Reverse<Option<u64>>,
}

/// Non-VDB candidate preference key (`RANK-01`, lower wins).
///
/// Matches Portage `(version, repo_priority, repo)` DESC without installed-repo
/// affinity, placing verified candidates ahead of `binpkg_no_equiv_ebuild`,
/// honoring `--newrepo` source-origin priority before binpkg preference, and
/// breaking equal-`build_time` binpkg ties deterministically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CandidateRankKey<'a> {
    /// `false` (verified) < `true` (`binpkg_no_equiv_ebuild`).
    pub(crate) binpkg_no_equiv_ebuild: bool,
    /// Higher version preferred.
    pub(crate) version: Reverse<&'a Version>,
    /// Under `--newrepo && !usepkgonly` (on verified candidates), compare source
    /// repo priority + name BEFORE preferring binpkg over ebuild.
    pub(crate) newrepo_origin: Option<(Reverse<i32>, Reverse<&'a str>)>,
    /// `true` (binpkg) preferred over `false` (ebuild).
    pub(crate) is_binpkg: Reverse<bool>,
    /// Binpkg-only tie-breaker (`Some` iff `is_binpkg`).
    pub(crate) binpkg_tiebreak: Option<BinpkgTiebreak>,
    /// Repository (or binrepo) priority DESC.
    pub(crate) repo_priority: Reverse<i32>,
    /// Repository name DESC.
    pub(crate) repo: Reverse<&'a str>,
}

/// Inputs for constructing a [`CandidateRankKey`] (`RANK-01`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CandidateRankInput<'a> {
    pub(crate) binpkg_no_equiv_ebuild: bool,
    pub(crate) version: &'a Version,
    pub(crate) is_binpkg: bool,
    pub(crate) repo: &'a str,
    pub(crate) repo_priority: i32,
    /// Source repository priority from `repos.conf` (used by `--newrepo`).
    pub(crate) source_repo_priority: i32,
    pub(crate) build_time: u64,
    pub(crate) build_id: Option<u64>,
    pub(crate) is_remote: bool,
    pub(crate) binpkg_use_mismatch: usize,
}

/// Ranking flags shared across candidates in one solve (`RANK-01`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CandidateRankPolicy {
    pub(crate) newrepo: bool,
    pub(crate) usepkgonly: bool,
    pub(crate) check_binpkg_use: bool,
}

impl<'a> CandidateRankKey<'a> {
    /// Builds the derived `Ord` key for one non-VDB candidate (`RANK-01`).
    pub(crate) fn from_input(input: CandidateRankInput<'a>, policy: CandidateRankPolicy) -> Self {
        let newrepo_origin =
            (policy.newrepo && !policy.usepkgonly && !input.binpkg_no_equiv_ebuild)
                .then_some((Reverse(input.source_repo_priority), Reverse(input.repo)));
        let binpkg_tiebreak = input.is_binpkg.then_some(BinpkgTiebreak {
            use_mismatch: if policy.check_binpkg_use {
                input.binpkg_use_mismatch
            } else {
                0
            },
            build_time: Reverse(input.build_time),
            is_remote: input.is_remote,
            binrepo_priority: Reverse(input.repo_priority),
            build_id: Reverse(input.build_id),
        });
        Self {
            binpkg_no_equiv_ebuild: input.binpkg_no_equiv_ebuild,
            version: Reverse(input.version),
            newrepo_origin,
            is_binpkg: Reverse(input.is_binpkg),
            binpkg_tiebreak,
            repo_priority: Reverse(input.repo_priority),
            repo: Reverse(input.repo),
        }
    }
}

/// Slot-level preference bucket combining [`VdbDisposition`] and `RANK-01`
/// (lower bucket wins in `resolvo::DependencyProvider::sort_candidates`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CandidateBucket {
    /// Winning replacement or kept VDB.
    Preferred = 0,
    /// Secondary candidate (VDB when replacement is preferred, or non-VDB when VDB is kept).
    Secondary = 1,
    /// Demoted visible candidate (non-winning replacement when VDB is preferred over it,
    /// or `binpkg_no_equiv_ebuild` when a verified non-VDB exists).
    Demoted = 2,
    /// Excluded upfront (`Candidates::excluded`).
    Excluded = 3,
}

/// Combined slot-level sort key for `sort_candidates` (`RANK-01` + `TRG-01..09`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SlotCandidateRankKey<'a> {
    pub(crate) bucket: CandidateBucket,
    pub(crate) replacement: CandidateRankKey<'a>,
}

/// Classifies a candidate into its [`CandidateBucket`] relative to the slot's
/// installed VDB disposition (`TRG-01..09`, `VIS-09`).
pub(crate) fn classify_candidate_bucket(
    is_excluded: bool,
    is_vdb: bool,
    binpkg_no_equiv_ebuild: bool,
    has_verified_non_vdb: bool,
    vdb_disposition: Option<&VdbDisposition>,
    beats_query: Option<&BeatsVdbQuery<'_>>,
) -> CandidateBucket {
    if is_excluded {
        return CandidateBucket::Excluded;
    }
    if has_verified_non_vdb && binpkg_no_equiv_ebuild {
        return CandidateBucket::Demoted;
    }
    let Some(disp) = vdb_disposition else {
        return CandidateBucket::Preferred;
    };
    match disp {
        VdbDisposition::ForceExclude(_) => {
            if is_vdb {
                CandidateBucket::Excluded
            } else {
                CandidateBucket::Preferred
            }
        }
        VdbDisposition::Keep => {
            if is_vdb {
                CandidateBucket::Preferred
            } else {
                CandidateBucket::Secondary
            }
        }
        VdbDisposition::PreferReplacement { .. } => {
            if is_vdb {
                CandidateBucket::Secondary
            } else if beats_query.is_some_and(|q| disp.beats_vdb(q)) {
                CandidateBucket::Preferred
            } else {
                CandidateBucket::Demoted
            }
        }
    }
}

/// Derived `Ord` key for ranking candidate slots of a multi-slot package
/// (`encode.rs::matching_slots_for_cpn`, lower wins).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SlotRankKey {
    /// `false` (active slot) < `true` (superseded by `--changed-slot`).
    pub(crate) is_superseded: bool,
    /// `--changed-slot` target slot preferred.
    pub(crate) is_changed_target: Reverse<bool>,
    /// Slot with a verified viable candidate preferred.
    pub(crate) has_verified_viable: Reverse<bool>,
    /// Slot with any viable candidate preferred.
    pub(crate) has_viable: Reverse<bool>,
    /// Installed VDB slot preferred when `prefer_installed_slot` is active.
    pub(crate) prefer_installed_vdb: Reverse<bool>,
    /// Highest viable version DESC.
    pub(crate) max_viable_ver: Reverse<Option<Version>>,
    /// Highest known version DESC.
    pub(crate) max_any_ver: Reverse<Option<Version>>,
    /// Slot name DESC.
    pub(crate) slot: Reverse<String>,
}

/// Derived `Ord` key for ranking viable slots of a `ChoiceGroupKind::MultiSlotAtom`
/// choice group (`SOLVE-01`, `VIS-09`, lower wins).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MultislotAtomRankKey {
    /// `--changed-slot` target slot preferred.
    pub(crate) is_changed_target: Reverse<bool>,
    /// Verified viable candidate (visible repo ebuild, visible verified binpkg,
    /// or viable kept VDB) preferred over unverified `binpkg_no_equiv_ebuild` (`VIS-09`).
    pub(crate) has_verified_viable: Reverse<bool>,
    /// Slot with a visible candidate preferred.
    pub(crate) slot_visible: Reverse<bool>,
    /// Best matching version DESC.
    pub(crate) best_ver: Reverse<Version>,
    /// Slot name DESC.
    pub(crate) slot: Reverse<String>,
}

/// Precedence tier for one `|| ( ... )` branch (`RANK-02`, lower wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum AnyOfBranchTier {
    /// Satisfied by installed VDB AND already in root/merge graph
    /// (without blocking another installed VDB package).
    VdbInGraph = 0,
    /// Satisfied by installed VDB (without blocking another installed VDB).
    Vdb = 1,
    /// Root target slot.
    RootTarget = 2,
    /// Already unconditionally pulled in the merge graph.
    InGraph = 3,
    /// Upgradable installed `(Cpn, Slot)` provider.
    UpgradableVdb = 4,
    /// Satisfiable via binary package (when `-k`/`-g` is enabled).
    Binpkg = 5,
    /// Viable positive branch not blocking another installed VDB package.
    Viable = 6,
    /// Viable branch containing a blocker matching another installed VDB package.
    ViableBlockingVdb = 7,
    /// Unviable branch.
    Unviable = 8,
}

impl AnyOfBranchTier {
    /// Returns `true` for branches already pulled into the root or merge graph.
    pub(crate) const fn is_in_graph(self) -> bool {
        matches!(self, Self::VdbInGraph | Self::RootTarget | Self::InGraph)
    }
}

/// Derived `Ord` key for ranking `|| ( ... )` branches (`RANK-02`, lower wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AnyOfBranchKey {
    pub(crate) tier: AnyOfBranchTier,
    /// Leftmost branch index tie-breaker.
    pub(crate) branch_idx: usize,
}

/// One top-cohort branch entry eligible for Portage `dep_zapdeps` pairwise
/// promotion (`RANK-02`).
#[derive(Debug, Clone)]
pub(crate) struct AnyOfCohortEntry {
    pub(crate) sid: SolvableId,
    pub(crate) all_in_graph: bool,
    pub(crate) all_installed_slots: bool,
    pub(crate) cp_best_ver: HashMap<Cpn, Version>,
}

/// Applies Portage `dep_zapdeps` pairwise cohort promotion (`RANK-02`) to
/// `cohort` in place:
/// - Promotes installed-slot branches over new-slot branches when `!want_update`.
/// - Promotes same-CPN upgrades without introducing downgrades.
/// - Promotes `all_in_graph` branches when neither displacing an installed-slot
///   branch under `!want_update` nor introducing a downgrade.
pub(crate) fn promote_any_of_cohort(cohort: &mut Vec<AnyOfCohortEntry>, want_update: bool) {
    for idx in 1..cohort.len() {
        let mut promote_to = None;
        for j in 0..idx {
            let c1 = &cohort[idx];
            let c2 = &cohort[j];
            if c1.all_installed_slots && !c2.all_installed_slots && !want_update {
                promote_to = Some(j);
                break;
            }
            let mut has_upgrade = false;
            let mut has_downgrade = false;
            for (cpn, v1) in &c1.cp_best_ver {
                if let Some(v2) = c2.cp_best_ver.get(cpn) {
                    match v1.cmp(v2) {
                        Ordering::Greater => has_upgrade = true,
                        Ordering::Less => has_downgrade = true,
                        Ordering::Equal => {}
                    }
                }
            }
            let prefer_upgrade = has_upgrade && !has_downgrade;
            let prefer_in_graph = c1.all_in_graph
                && !c2.all_in_graph
                && !(c2.all_installed_slots && !c1.all_installed_slots && !want_update)
                && !(has_downgrade && !has_upgrade);
            if prefer_upgrade || prefer_in_graph {
                promote_to = Some(j);
                break;
            }
        }
        if let Some(j) = promote_to {
            let entry = cohort.remove(idx);
            cohort.insert(j, entry);
        }
    }
}
