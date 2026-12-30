//! Pre-indexed, zero-clone in-memory `profiles/updates` (`move` / `slotmove`)
//! rewriter applied once during [`super::UseEvaluator::new`] compilation to
//! `/etc/portage/package.*` and `/etc/portage/profile/package.*` rules.
//!
//! Matches Portage `portage/update.py:update_dbentry` + `update_config_files`
//! without mutating any on-disk user configuration files (`docs/COMPATIBILITY.md` §1).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;

use mortis_pms::{Cpn, DepAtom, PackagePattern, Slot, SlotDep};

use crate::config::{PortageConfig, ProfileNode, UpdateEntry, join_under};

/// CPN-indexed view over chronological [`UpdateEntry`] references, enabling
/// O(1) fast-path skip for unaffected atoms and O(chain) sequential rewriting
/// for moved or slot-moved atoms.
#[derive(Debug, Default)]
struct IndexedRuleUpdates<'a> {
    entries: Vec<&'a UpdateEntry>,
    by_cpn: HashMap<&'a Cpn, Vec<usize>>,
}

impl<'a> IndexedRuleUpdates<'a> {
    fn from_entries(entries: Vec<&'a UpdateEntry>) -> Self {
        let mut by_cpn: HashMap<&'a Cpn, Vec<usize>> = HashMap::new();
        for (idx, entry) in entries.iter().enumerate() {
            match entry {
                UpdateEntry::Move { old, .. } => {
                    by_cpn.entry(old).or_default().push(idx);
                }
                UpdateEntry::SlotMove { atom, .. } => {
                    // Match Portage `portage/update.py:update_dbentry`: skip
                    // versioned `slotmove` atoms when rewriting config rules.
                    if atom.op.is_none() && atom.version.is_none() {
                        by_cpn.entry(&atom.cpn).or_default().push(idx);
                    }
                }
            }
        }
        Self { entries, by_cpn }
    }

    fn is_empty(&self) -> bool {
        self.by_cpn.is_empty()
    }

    /// Rewrites `atom` in chronological order across `move` and unversioned
    /// `slotmove` directives, returning `Some(rewritten)` only when at least
    /// one directive modified `atom`.
    fn try_rewrite_atom(&self, atom: &DepAtom) -> Option<DepAtom> {
        let mut idxs = self.by_cpn.get(&atom.cpn)?;
        let mut cur = atom.clone();
        let mut changed = false;
        let mut after: Option<usize> = None;

        loop {
            let start = match after {
                None => 0,
                Some(prev) => idxs.partition_point(|&i| i <= prev),
            };
            let Some(&idx) = idxs.get(start) else {
                break;
            };
            after = Some(idx);
            match self.entries[idx] {
                UpdateEntry::Move { old, new } => {
                    if cur.cpn == *old {
                        cur.cpn = new.clone();
                        changed = true;
                        let Some(next) = self.by_cpn.get(&cur.cpn) else {
                            break;
                        };
                        idxs = next;
                    }
                }
                UpdateEntry::SlotMove {
                    atom: move_atom,
                    old_slot,
                    new_slot,
                } => {
                    if cur.cpn == move_atom.cpn
                        && let Some(sd) = &cur.slot
                        && let Some(rewritten) = try_rewrite_slot_dep(sd, old_slot, new_slot)
                    {
                        cur.slot = Some(rewritten);
                        changed = true;
                    }
                }
            }
        }

        changed.then_some(cur)
    }
}

/// Scoped in-memory `profiles/updates` rewriter built once at
/// [`super::UseEvaluator::new`] construction time and discarded immediately
/// after rule tables finish compiling (zero runtime cost per package).
#[derive(Debug, Default)]
pub(super) struct RuleUpdates<'a> {
    global: IndexedRuleUpdates<'a>,
    by_repo: HashMap<&'a str, usize>,
    repo_tables: Vec<IndexedRuleUpdates<'a>>,
    scoped_active: bool,
    user_profile_paths: Vec<PathBuf>,
}

impl<'a> RuleUpdates<'a> {
    /// Builds a borrowed, pre-indexed update table from `config`.
    /// Performs zero heap allocations when no `profiles/updates` exist.
    pub(super) fn from_config(config: &'a PortageConfig) -> Self {
        if config.updates.is_empty() && config.repo_updates.is_empty() {
            return Self::default();
        }

        let global_entries: Vec<&'a UpdateEntry> = if !config.updates.is_empty() {
            config.updates.entries.iter().collect()
        } else {
            config
                .repo_updates
                .values()
                .flat_map(|u| u.entries.iter())
                .collect()
        };
        let global = IndexedRuleUpdates::from_entries(global_entries);

        let scoped_active = !config.repo_updates.is_empty();
        let mut by_repo: HashMap<&'a str, usize> = HashMap::new();
        let mut repo_tables: Vec<IndexedRuleUpdates<'a>> = Vec::new();
        if scoped_active {
            for rc in &config.repos {
                let entries = collect_scoped_entries(config, &rc.masters, &rc.name);
                if entries.is_empty() {
                    continue;
                }
                let table_idx = repo_tables.len();
                repo_tables.push(IndexedRuleUpdates::from_entries(entries));
                for alias in &rc.aliases {
                    by_repo.insert(alias.as_str(), table_idx);
                }
                by_repo.insert(rc.name.as_str(), table_idx);
            }
            for (name, ru) in &config.repo_updates {
                if by_repo.contains_key(name.as_str()) || ru.is_empty() {
                    continue;
                }
                let table_idx = repo_tables.len();
                repo_tables.push(IndexedRuleUpdates::from_entries(
                    ru.entries.iter().collect(),
                ));
                by_repo.insert(name.as_str(), table_idx);
            }
        }

        // Only probe `/etc/portage/profile` on disk if updates exist AND a
        // non-repo profile node has an explicit `eapi` file (`!user_config`).
        let mut user_profile_paths = Vec::new();
        let has_explicit_eapi_candidate = config
            .profiles
            .iter()
            .any(|n| !n.user_config && n.repo.is_none() && !n.path.as_os_str().is_empty());
        if has_explicit_eapi_candidate {
            let raw = join_under(&config.config_root, "etc/portage/profile");
            if let Ok(canon) = fs::canonicalize(&raw)
                && canon != raw
            {
                user_profile_paths.push(canon);
            }
            user_profile_paths.push(raw);
        }

        Self {
            global,
            by_repo,
            repo_tables,
            scoped_active,
            user_profile_paths,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.global.is_empty() && self.repo_tables.is_empty()
    }

    /// Returns `true` when `node` represents `/etc/portage/profile` (with or
    /// without an explicit `eapi` file) rather than a repository profile.
    pub(super) fn is_user_profile_node(&self, node: &ProfileNode) -> bool {
        if node.user_config {
            return true;
        }
        if node.repo.is_some() || node.path.as_os_str().is_empty() {
            return false;
        }
        self.user_profile_paths.iter().any(|p| p == &node.path)
            || node.path.ends_with("etc/portage/profile")
    }

    /// Returns `Some(rewritten)` when `pat` is a non-wildcard atom modified by
    /// `profiles/updates`, or `None` when untouched (avoiding clones/formatting).
    pub(super) fn try_rewrite_pattern(&self, pat: &PackagePattern) -> Option<PackagePattern> {
        if self.is_empty() {
            return None;
        }
        let PackagePattern::Exact(atom) = pat else {
            return None;
        };
        let indexed = if let Some(repo) = atom.repo.as_deref()
            && self.scoped_active
        {
            let &idx = self.by_repo.get(repo)?;
            &self.repo_tables[idx]
        } else {
            &self.global
        };
        indexed.try_rewrite_atom(atom).map(PackagePattern::Exact)
    }

    /// Consumes `pat` and returns the updated pattern (or `pat` unchanged).
    pub(super) fn rewrite_pattern(&self, pat: PackagePattern) -> PackagePattern {
        self.try_rewrite_pattern(&pat).unwrap_or(pat)
    }
}

fn collect_scoped_entries<'a>(
    config: &'a PortageConfig,
    direct_masters: &[String],
    repo: &str,
) -> Vec<&'a UpdateEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for master in direct_masters {
        if seen.insert(master.as_str())
            && let Some(u) = config.repo_updates.get(master)
        {
            entries.extend(u.entries.iter());
        }
    }
    if seen.insert(repo)
        && let Some(u) = config.repo_updates.get(repo)
    {
        entries.extend(u.entries.iter());
    }
    entries
}

fn try_rewrite_slot_dep(sd: &SlotDep, old_slot: &Slot, new_slot: &Slot) -> Option<SlotDep> {
    let apply_sub = |cur_ss: &str| -> String {
        if old_slot.subslot.is_none() && new_slot.subslot.is_none() {
            // Match Portage `portage/update.py:update_dbentry`: implicit
            // sub-slot equal to the old main slot moves with it (`0/0 -> 1/1`),
            // while a distinct explicit sub-slot (`0/75 -> 1/75`) is preserved.
            if cur_ss == old_slot.slot {
                new_slot.slot.clone()
            } else {
                cur_ss.to_owned()
            }
        } else {
            new_slot.effective_subslot().to_owned()
        }
    };
    let next = match sd {
        SlotDep::Exact(s, None) if old_slot.subslot.is_none() && *s == old_slot.slot => {
            SlotDep::Exact(new_slot.slot.clone(), new_slot.subslot.clone())
        }
        SlotDep::Exact(s, Some(cur_ss))
            if *s == old_slot.slot && old_slot.subslot.as_deref().is_none_or(|o| o == cur_ss) =>
        {
            SlotDep::Exact(new_slot.slot.clone(), Some(apply_sub(cur_ss)))
        }
        SlotDep::SlotEqual(s) if old_slot.subslot.is_none() && *s == old_slot.slot => {
            match &new_slot.subslot {
                Some(sub) => SlotDep::SlotSubslotEqual(new_slot.slot.clone(), sub.clone()),
                None => SlotDep::SlotEqual(new_slot.slot.clone()),
            }
        }
        SlotDep::SlotSubslotEqual(s, cur_ss)
            if *s == old_slot.slot && old_slot.subslot.as_deref().is_none_or(|o| o == cur_ss) =>
        {
            SlotDep::SlotSubslotEqual(new_slot.slot.clone(), apply_sub(cur_ss))
        }
        _ => return None,
    };
    (next != *sd).then_some(next)
}
