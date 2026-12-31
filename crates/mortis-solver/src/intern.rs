//! Dense interning arenas for `resolvo::Interner` (`NameId`, `SolvableId`,
//! `VersionSetId`, `VersionSetUnionId`, `ConditionId`, `StringId`).

use std::collections::HashMap;
use std::fmt;

use mortis_pms::{Cpn, SlotDep};
use resolvo::{
    Condition, ConditionId, DenseIndex, NameId, SolvableId, StringId, VersionSetId,
    VersionSetUnionId,
};

use crate::model::{ExclusionTag, GroundedAtom};

/// Semantic flavor of a synthetic [`NameKey::AnyOfGroup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChoiceGroupKind {
    /// Explicit PMS `|| ( ... )` disjunction (or single-branch root soft-slot).
    AnyOf,
    /// Update-scoped multi-slot positive atom (`SOLVE-01`), encoding slot
    /// choice as an explicit branchable group so `DecideQueue` cannot
    /// short-circuit on an older installed slot.
    MultiSlotAtom(Box<GroundedAtom>),
}

/// Logical package identity in `resolvo` (`allow_multiple = false`).
///
/// Keying real packages by `(Cpn, Slot)` allows multi-slot coexistence
/// (`python:3.12` + `python:3.13`) while keeping intra-slot versions mutually
/// exclusive. Synthetic `AnyOfGroup` names encode asymmetric `|| ( (a b) c )`
/// disjunctions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NameKey {
    /// Real Portage `(category/package, SLOT)` pair.
    PkgSlot {
        /// Category/package name.
        cpn: Cpn,
        /// Main `SLOT` (e.g. `"0"`, `"3.13"`).
        slot: String,
    },
    /// Synthetic auxiliary name for one `|| ( ... )` disjunction.
    AnyOfGroup(u32),
}

/// One concrete requirement inside an `AnyOfBranch`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum BranchItem {
    /// Positive or blocker grounded atom.
    Atom(Box<GroundedAtom>),
    /// Nested synthetic `AnyOfGroup`.
    AnyOf(u32),
}

/// Concrete candidate solvable in `resolvo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SolvableEntry {
    /// Installed package in `/var/db/pkg` (`VdbIndex::packages[vdb_idx]`).
    Vdb {
        /// Owning `NameId` (`PkgSlot`).
        name: NameId,
        /// Index into `VdbIndex::packages`.
        vdb_idx: usize,
    },
    /// Binary package (`BinpkgIndex::packages[binpkg_idx]`).
    Binpkg {
        /// Owning `NameId` (`PkgSlot`).
        name: NameId,
        /// Index into `BinpkgIndex::packages`.
        binpkg_idx: usize,
    },
    /// Source ebuild (`RepoIndex::packages[repo_idx]`).
    Ebuild {
        /// Owning `NameId` (`PkgSlot`).
        name: NameId,
        /// Index into `RepoIndex::packages`.
        repo_idx: usize,
    },
    /// One branch of a synthetic `AnyOfGroup`.
    AnyOfBranch {
        /// Owning `NameId` (`AnyOfGroup`).
        name: NameId,
        /// Owning real package `SolvableId` (`None` for root soft-slot requests).
        owner_sid: Option<SolvableId>,
        /// Group identifier.
        group_id: u32,
        /// Original 0-based leftmost branch index.
        branch_idx: usize,
        /// Requirements/blockers implied by selecting this branch.
        items: Vec<BranchItem>,
        /// Human-readable branch summary.
        label: String,
    },
}

impl SolvableEntry {
    /// Owning `NameId` for this solvable.
    pub(crate) fn name(&self) -> NameId {
        match *self {
            Self::Vdb { name, .. }
            | Self::Binpkg { name, .. }
            | Self::Ebuild { name, .. }
            | Self::AnyOfBranch { name, .. } => name,
        }
    }
}

/// Metadata stored for a synthetic `AnyOfGroup` (`ChoiceGroupKind::{AnyOf, MultiSlotAtom}`).
#[derive(Debug, Clone)]
pub(crate) struct AnyOfGroupData {
    /// Owning `NameId`.
    pub(crate) name: NameId,
    /// Semantic flavor (`AnyOf` vs `MultiSlotAtom`).
    pub(crate) kind: ChoiceGroupKind,
    /// Human-readable label (`one of (...)` for `AnyOf`; `atom.to_string()` for `MultiSlotAtom`).
    pub(crate) label: String,
    /// Branch solvables in original order.
    pub(crate) branches: Vec<SolvableId>,
    /// Branch solvables sorted by Portage precedence (populated on first query).
    pub(crate) ranked: Vec<SolvableId>,
}

/// Version-set semantics queried by `resolvo::DependencyProvider::filter_candidates`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum VersionSetKey {
    /// Positive dependency atom on a specific `(Cpn, Slot)`.
    Atom {
        /// Target `NameId` (`PkgSlot`).
        name: NameId,
        /// Grounded atom constraint.
        atom: GroundedAtom,
    },
    /// Blocker constraint (`!atom` / `!!atom`): matches ALLOWED candidates
    /// (not blocked, or equal to `exempt_self`) so `inverse = true` returns
    /// exactly the forbidden candidates.
    Blocker {
        /// Target `NameId` (`PkgSlot`).
        name: NameId,
        /// Grounded blocker atom.
        atom: GroundedAtom,
        /// Self-block exemption (`Some(owner)` when the blocker atom would
        /// match `owner` itself).
        exempt_self: Option<SolvableId>,
    },
    /// Matches any branch of a synthetic `AnyOfGroup`.
    AnyOfAll {
        /// Target `NameId` (`AnyOfGroup`).
        name: NameId,
    },
    /// Matches candidates of `(Cpn, Slot)` whose effective subslot != `excluded_subslot`
    /// (used as the condition of lazy sub-slot `:=` rebuild triggers).
    NotSubslot {
        /// Target `NameId` (`PkgSlot`).
        name: NameId,
        /// Subslot that does NOT trigger rebuild.
        excluded_subslot: String,
    },
    /// Matches any candidate of `(Cpn, Slot)` (used as the target of lazy
    /// sub-slot `:=` rebuild triggers).
    AnyInSlot {
        /// Target `NameId` (`PkgSlot`).
        name: NameId,
    },
    /// Requires an installed protected (`@system`/`@profile`/`@world`) or
    /// hard-blocked (`!!`) `(Cpn, Slot)` to stay installed or be replaced in-slot
    /// rather than silently uninstalled by a blocker.
    ProtectedSlot {
        /// Target `NameId` (`PkgSlot`).
        name: NameId,
        /// Human-readable protection/blocker reason for conflict diagnostics.
        reason: String,
    },
    /// Restricts a synthetic `AnyOfGroup` to a subset of preferred branches
    /// (used by post-solve VSIDS preference tightening).
    PinBranches {
        /// Target `NameId` (`AnyOfGroup`).
        name: NameId,
        /// Allowed branch solvables.
        allowed: Vec<SolvableId>,
    },
}

impl VersionSetKey {
    /// Owning `NameId` of this version set.
    pub(crate) fn name(&self) -> NameId {
        match *self {
            Self::Atom { name, .. }
            | Self::Blocker { name, .. }
            | Self::AnyOfAll { name }
            | Self::NotSubslot { name, .. }
            | Self::AnyInSlot { name }
            | Self::ProtectedSlot { name, .. }
            | Self::PinBranches { name, .. } => name,
        }
    }
}

/// Arena backing all `resolvo` IDs with O(1) interning and deduplication.
#[derive(Debug, Default)]
pub(crate) struct InternArena {
    /// `NameId -> NameKey`.
    pub(crate) names: Vec<NameKey>,
    name_index: HashMap<NameKey, NameId>,

    /// `SolvableId -> SolvableEntry`.
    pub(crate) solvables: Vec<SolvableEntry>,

    /// Synthetic `AnyOfGroup` metadata (`group_id -> data`).
    pub(crate) any_of_groups: Vec<AnyOfGroupData>,
    /// Deduplication index for `ChoiceGroupKind::MultiSlotAtom` keyed by
    /// `(owner_sid, GroundedAtom)` (`SOLVE-01`).
    multislot_group_index: HashMap<(Option<SolvableId>, GroundedAtom), (u32, NameId)>,

    /// `VersionSetId -> VersionSetKey`.
    pub(crate) version_sets: Vec<VersionSetKey>,
    vs_index: HashMap<VersionSetKey, VersionSetId>,

    /// `VersionSetUnionId -> Vec<VersionSetId>` in deterministic preference order.
    pub(crate) unions: Vec<Vec<VersionSetId>>,
    union_index: HashMap<Vec<VersionSetId>, VersionSetUnionId>,

    /// `ConditionId -> Condition`.
    pub(crate) conditions: Vec<Condition>,
    cond_index: HashMap<Condition, ConditionId>,

    /// `StringId -> (ExclusionTag, formatted text)`.
    pub(crate) exclusions: Vec<(ExclusionTag, String)>,
    excl_index: HashMap<ExclusionTag, StringId>,

    /// Host `ARCH` (e.g. `"amd64"`) used to filter noisy multi-arch keyword
    /// exclusions in conflict explanations.
    pub(crate) host_arch: Option<String>,
}

impl InternArena {
    /// Interns a `(Cpn, Slot)` `NameId`.
    pub(crate) fn intern_pkg_slot(&mut self, cpn: Cpn, slot: String) -> NameId {
        let key = NameKey::PkgSlot { cpn, slot };
        if let Some(&id) = self.name_index.get(&key) {
            return id;
        }
        let id = NameId::from_index(self.names.len());
        self.names.push(key.clone());
        self.name_index.insert(key, id);
        id
    }

    /// Allocates a new `SolvableId`.
    pub(crate) fn alloc_solvable(&mut self, entry: SolvableEntry) -> SolvableId {
        let id = SolvableId::from_index(self.solvables.len());
        self.solvables.push(entry);
        id
    }

    /// Allocates a synthetic `AnyOfGroup` with one branch solvable per branch.
    pub(crate) fn alloc_any_of(
        &mut self,
        owner_sid: Option<SolvableId>,
        branches: Vec<(Vec<BranchItem>, String)>,
    ) -> (u32, NameId) {
        let group_id = self.any_of_groups.len() as u32;
        let key = NameKey::AnyOfGroup(group_id);
        let name = NameId::from_index(self.names.len());
        self.names.push(key.clone());
        self.name_index.insert(key, name);

        let label = format!(
            "one of ({})",
            branches
                .iter()
                .map(|(_, l)| l.as_str())
                .collect::<Vec<_>>()
                .join(" or ")
        );
        let mut branch_ids = Vec::with_capacity(branches.len());
        for (branch_idx, (items, b_label)) in branches.into_iter().enumerate() {
            let sid = self.alloc_solvable(SolvableEntry::AnyOfBranch {
                name,
                owner_sid,
                group_id,
                branch_idx,
                items,
                label: b_label,
            });
            branch_ids.push(sid);
        }
        self.any_of_groups.push(AnyOfGroupData {
            name,
            kind: ChoiceGroupKind::AnyOf,
            label,
            branches: branch_ids,
            ranked: Vec::new(),
        });
        (group_id, name)
    }

    /// Interns (deduplicating by `(owner_sid, atom)`) a synthetic
    /// `ChoiceGroupKind::MultiSlotAtom` choice group (`SOLVE-01`) with one
    /// branch solvable per slot in `slots`.
    ///
    /// Renders strictly as `atom.to_string()` (never `one of (...)`).
    pub(crate) fn alloc_multislot_atom(
        &mut self,
        owner_sid: Option<SolvableId>,
        atom: GroundedAtom,
        slots: &[String],
    ) -> (u32, NameId) {
        let dedup_key = (owner_sid, atom.clone());
        if let Some(&existing) = self.multislot_group_index.get(&dedup_key) {
            return existing;
        }
        let group_id = self.any_of_groups.len() as u32;
        let key = NameKey::AnyOfGroup(group_id);
        let name = NameId::from_index(self.names.len());
        self.names.push(key.clone());
        self.name_index.insert(key, name);

        let label = atom.to_string();
        let is_slot_op_equal = matches!(atom.slot, Some(SlotDep::Equal));
        let mut branch_ids = Vec::with_capacity(slots.len());
        for (branch_idx, slot) in slots.iter().enumerate() {
            let mut slot_atom = atom.clone();
            slot_atom.slot = Some(if is_slot_op_equal {
                SlotDep::SlotEqual(slot.clone())
            } else {
                SlotDep::Exact(slot.clone(), None)
            });
            let b_label = slot_atom.to_string();
            let sid = self.alloc_solvable(SolvableEntry::AnyOfBranch {
                name,
                owner_sid,
                group_id,
                branch_idx,
                items: vec![BranchItem::Atom(Box::new(slot_atom))],
                label: b_label,
            });
            branch_ids.push(sid);
        }
        self.any_of_groups.push(AnyOfGroupData {
            name,
            kind: ChoiceGroupKind::MultiSlotAtom(Box::new(atom)),
            label,
            branches: branch_ids,
            ranked: Vec::new(),
        });
        self.multislot_group_index
            .insert(dedup_key, (group_id, name));
        (group_id, name)
    }

    /// Interns a `VersionSetKey`.
    pub(crate) fn intern_vs(&mut self, key: VersionSetKey) -> VersionSetId {
        if let Some(&id) = self.vs_index.get(&key) {
            return id;
        }
        let id = VersionSetId::from_index(self.version_sets.len());
        self.version_sets.push(key.clone());
        self.vs_index.insert(key, id);
        id
    }

    /// Interns an ordered `VersionSetUnionId`.
    pub(crate) fn intern_union(&mut self, sets: Vec<VersionSetId>) -> VersionSetUnionId {
        if let Some(&id) = self.union_index.get(&sets) {
            return id;
        }
        let id = VersionSetUnionId::from_index(self.unions.len());
        self.unions.push(sets.clone());
        self.union_index.insert(sets, id);
        id
    }

    /// Interns a `Condition`.
    pub(crate) fn intern_condition(&mut self, cond: Condition) -> ConditionId {
        if let Some(&id) = self.cond_index.get(&cond) {
            return id;
        }
        let id = ConditionId::from_index(self.conditions.len());
        self.conditions.push(cond.clone());
        self.cond_index.insert(cond, id);
        id
    }

    /// Interns an [`ExclusionTag`] as a `StringId`.
    pub(crate) fn intern_exclusion(&mut self, tag: ExclusionTag) -> StringId {
        if let Some(&id) = self.excl_index.get(&tag) {
            return id;
        }
        let text = tag.display_for_arch(self.host_arch.as_deref());
        let id = StringId::from_index(self.exclusions.len());
        self.exclusions.push((tag.clone(), text));
        self.excl_index.insert(tag, id);
        id
    }

    /// Formats a `NameId` for conflict displays.
    pub(crate) fn format_name(&self, name: NameId) -> String {
        match &self.names[name.to_index()] {
            NameKey::PkgSlot { cpn, slot } => format!("{cpn}:{slot}"),
            NameKey::AnyOfGroup(g) => self.any_of_groups[*g as usize].label.clone(),
        }
    }

    /// Formats a `VersionSetId` (without repeating the package name).
    pub(crate) fn format_version_set(&self, vs: VersionSetId) -> String {
        match &self.version_sets[vs.to_index()] {
            VersionSetKey::Atom { atom, .. } => atom.display_constraint(),
            VersionSetKey::Blocker { atom, .. } => format!("blocked by {atom}"),
            VersionSetKey::AnyOfAll { .. } => String::new(),
            VersionSetKey::NotSubslot {
                excluded_subslot, ..
            } => format!("sub-slot changes from {excluded_subslot}"),
            VersionSetKey::AnyInSlot { .. } => "*".to_owned(),
            VersionSetKey::ProtectedSlot { reason, .. } => format!("({reason})"),
            VersionSetKey::PinBranches { allowed, .. } => {
                if allowed
                    .iter()
                    .all(|sid| matches!(self.solvables[sid.to_index()], SolvableEntry::Vdb { .. }))
                    && !allowed.is_empty()
                {
                    "installed package".to_owned()
                } else {
                    let labels: Vec<&str> = allowed
                        .iter()
                        .filter_map(|sid| match &self.solvables[sid.to_index()] {
                            SolvableEntry::AnyOfBranch { label, .. } => Some(label.as_str()),
                            _ => None,
                        })
                        .collect();
                    if !labels.is_empty() && labels.len() <= 2 {
                        format!("preferred alternative: {}", labels.join(" or "))
                    } else {
                        "preferred alternative".to_owned()
                    }
                }
            }
        }
    }
}

/// Helper wrapper to return owned `String` as `impl Display + '_`.
pub(crate) struct OwnedDisplay(pub(crate) String);

impl fmt::Display for OwnedDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
