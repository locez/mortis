//! Pure `profiles/updates` (`move` / `slotmove`) rewriting helpers shared across
//! SAT resolution, `depclean`, `why`, `WorldMatcher`, sets, and hydration.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, Slot, SlotDep};
use mortis_store::config::{PortageConfig, RepoUpdates, UpdateEntry};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::{VdbIndex, VdbPkg};

static EMPTY_UPDATES: LazyLock<IndexedUpdates> = LazyLock::new(IndexedUpdates::default);

/// O(1)-prefiltered, CPN-indexed view over [`RepoUpdates`]: records the exact
/// chronological entry indices touching each `Cpn` (`Move::old` or
/// `SlotMove::atom.cpn`) so unaffected atoms (99%+ on real Gentoo) bypass
/// linear scans over historical `profiles/updates` entries with zero cloning.
#[derive(Debug, Clone, Default)]
pub(crate) struct IndexedUpdates {
    raw: RepoUpdates,
    by_cpn: HashMap<Cpn, Vec<usize>>,
}

impl IndexedUpdates {
    fn new(raw: RepoUpdates) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::new();
        for (idx, entry) in raw.entries.iter().enumerate() {
            match entry {
                UpdateEntry::Move { old, .. } => {
                    by_cpn.entry(old.clone()).or_default().push(idx);
                }
                UpdateEntry::SlotMove { atom, .. } => {
                    by_cpn.entry(atom.cpn.clone()).or_default().push(idx);
                }
            }
        }
        Self { raw, by_cpn }
    }

    /// Applies chronological `move` directives to `cpn` in O(chain) time.
    pub(crate) fn rewrite_cpn(&self, cpn: &Cpn) -> Cpn {
        let Some(mut idxs) = self.by_cpn.get(cpn) else {
            return cpn.clone();
        };
        let mut cur = cpn.clone();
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
            if let UpdateEntry::Move { old, new } = &self.raw.entries[idx]
                && cur == *old
            {
                cur = new.clone();
                let Some(next) = self.by_cpn.get(&cur) else {
                    break;
                };
                idxs = next;
            }
        }
        cur
    }

    /// Applies chronological `move` directives to `cpv` in O(chain) time.
    pub(crate) fn rewrite_cpv(&self, cpv: &Cpv) -> Cpv {
        let cpn = cpv.cpn();
        if !self.by_cpn.contains_key(&cpn) {
            return cpv.clone();
        }
        let moved = self.rewrite_cpn(&cpn);
        Cpv {
            category: moved.category,
            package: moved.package,
            version: cpv.version.clone(),
        }
    }

    /// Applies chronological `move` and `slotmove` directives to `atom` in O(chain) time.
    pub(crate) fn rewrite_dep_atom(&self, atom: &DepAtom) -> DepAtom {
        let Some(mut idxs) = self.by_cpn.get(&atom.cpn) else {
            return atom.clone();
        };
        let mut cur = atom.clone();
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
            match &self.raw.entries[idx] {
                UpdateEntry::Move { old, new } => {
                    if cur.cpn == *old {
                        cur.cpn = new.clone();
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
                    // Match Portage `portage/update.py:update_dbentry`: skip versioned
                    // `slotmove` atoms when rewriting dependency strings, since version
                    // ranges on dep atoms cannot be matched soundly as concrete CPVs.
                    if cur.cpn == move_atom.cpn
                        && move_atom.op.is_none()
                        && move_atom.version.is_none()
                        && let Some(sd) = &cur.slot
                    {
                        cur.slot = Some(rewrite_slot_dep(sd, old_slot, new_slot));
                    }
                }
            }
        }
        cur
    }

    /// Applies `move`/`slotmove` directives in place across `expr`, skipping
    /// unaffected atoms in O(1) without cloning.
    pub(crate) fn rewrite_dep_expr(&self, expr: &mut DepExpr<DepAtom>) {
        if self.by_cpn.is_empty() {
            return;
        }
        match expr {
            DepExpr::Item(atom) => {
                if self.by_cpn.contains_key(&atom.cpn) {
                    *atom = self.rewrite_dep_atom(atom);
                }
            }
            DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
                for item in items {
                    self.rewrite_dep_expr(item);
                }
            }
            DepExpr::UseCond { body, .. } => {
                for item in body {
                    self.rewrite_dep_expr(item);
                }
            }
        }
    }

    fn effective_vdb_cpv_slot(&self, vdb: &VdbPkg) -> (Cpv, Slot) {
        if !self.by_cpn.contains_key(&vdb.cpn) {
            return (vdb.cpv.clone(), vdb.slot.clone());
        }
        (
            self.raw.rewrite_cpv(&vdb.cpv),
            self.raw.rewrite_slot(&vdb.cpv, &vdb.slot),
        )
    }

    fn effective_binpkg_cpv_slot(&self, pkg: &BinpkgEntry) -> (Cpv, Slot) {
        if !self.by_cpn.contains_key(&pkg.cpn) {
            return (pkg.cpv.clone(), pkg.slot.clone());
        }
        (
            self.raw.rewrite_cpv(&pkg.cpv),
            self.raw.rewrite_slot(&pkg.cpv, &pkg.slot),
        )
    }
}

/// Precomputed per-repository `profiles/updates` index (P-12) so hot solver,
/// depclean, and query loops perform O(1) borrowed lookups without cloning
/// `RepoUpdates` and without leaking unrelated overlays' moves across repos.
#[derive(Debug, Clone)]
pub(crate) struct ScopedUpdates {
    global: IndexedUpdates,
    by_repo: HashMap<String, IndexedUpdates>,
    /// Precomputed O(1) reverse move index (`final_cpn -> all historical old CPNs`).
    reverse_moves: HashMap<Cpn, Vec<Cpn>>,
    scoped_active: bool,
    main_repo: String,
}

fn collect_reverse_moves_into(u: &RepoUpdates, out: &mut HashMap<Cpn, BTreeSet<Cpn>>) {
    if u.is_empty() {
        return;
    }
    // Single O(E) pass computing final destination of every moved CPN.
    let mut forward: HashMap<Cpn, Cpn> = HashMap::new();
    let mut by_dest: HashMap<Cpn, Vec<Cpn>> = HashMap::new();
    for entry in &u.entries {
        if let UpdateEntry::Move { old, new } = entry {
            let mut movers = by_dest.remove(old).unwrap_or_default();
            movers.push(old.clone());
            let dest_list = by_dest.entry(new.clone()).or_default();
            for m in movers {
                forward.insert(m.clone(), new.clone());
                dest_list.push(m);
            }
        }
    }
    for (old, final_cpn) in forward {
        out.entry(final_cpn).or_default().insert(old);
    }
}

impl ScopedUpdates {
    /// Builds a per-repo scoped updates table from `config`.
    pub(crate) fn from_config(config: &PortageConfig) -> Self {
        let scoped_active = !config.repo_updates.is_empty();
        let mut by_repo: HashMap<String, IndexedUpdates> = HashMap::new();
        let mut rev_sets: HashMap<Cpn, BTreeSet<Cpn>> = HashMap::new();
        collect_reverse_moves_into(&config.updates, &mut rev_sets);
        if scoped_active {
            for rc in &config.repos {
                let scoped = IndexedUpdates::new(config.updates_for_repo(Some(&rc.name)));
                collect_reverse_moves_into(&scoped.raw, &mut rev_sets);
                for alias in &rc.aliases {
                    by_repo.insert(alias.clone(), scoped.clone());
                }
                by_repo.insert(rc.name.clone(), scoped);
            }
            for name in config.repo_updates.keys() {
                by_repo.entry(name.clone()).or_insert_with(|| {
                    let scoped = IndexedUpdates::new(config.updates_for_repo(Some(name)));
                    collect_reverse_moves_into(&scoped.raw, &mut rev_sets);
                    scoped
                });
            }
        }
        let reverse_moves = rev_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        Self {
            global: IndexedUpdates::new(config.updates.clone()),
            by_repo,
            reverse_moves,
            scoped_active,
            main_repo: config.main_repo.clone(),
        }
    }

    /// Returns `true` when neither global nor per-repo updates contain entries.
    pub(crate) fn is_empty(&self) -> bool {
        self.global.raw.is_empty() && self.by_repo.values().all(|u| u.raw.is_empty())
    }

    /// Portage uses the main repository's updates for installed packages
    /// whose original repository is missing or no longer configured.
    pub(crate) fn for_repo(&self, repo: Option<&str>) -> &IndexedUpdates {
        if !self.scoped_active {
            return &self.global;
        }
        repo.and_then(|name| self.by_repo.get(name))
            .or_else(|| self.by_repo.get(&self.main_repo))
            .unwrap_or(&EMPTY_UPDATES)
    }

    /// Like Portage's world update, rewrite one root using the best installed
    /// match. An unslotted atom spanning repositories follows one origin only.
    /// Slot-qualified roots select their own origin before comparing versions.
    pub(crate) fn rewrite_root_atom(&self, vdb: &VdbIndex, atom: &DepAtom) -> DepAtom {
        if !self.scoped_active {
            return self.global.rewrite_dep_atom(atom);
        }
        if let Some(repo) = &atom.repo {
            return self
                .by_repo
                .get(repo)
                .unwrap_or(&EMPTY_UPDATES)
                .rewrite_dep_atom(atom);
        }
        // The VDB may still store the name and slot from before a move.
        // A bumped version or a new slot can still identify the installed
        // origin by name. Never borrow moves from an unrelated alias.
        let best = std::iter::once(&atom.cpn)
            .chain(self.reverse_moves.get(&atom.cpn).into_iter().flatten())
            .flat_map(|cpn| vdb.get(cpn))
            .filter_map(|pkg| {
                let (cpv, slot) = self.effective_vdb_cpv_slot(pkg);
                if pkg.cpn != atom.cpn && cpv.cpn() != atom.cpn {
                    return None;
                }
                let strict = atom.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo))
                    || atom.matches_pkg(&cpv, Some(&slot), Some(&pkg.repo));
                Some((strict, pkg))
            })
            .max_by_key(|(strict, pkg)| (*strict, &pkg.cpv.version, pkg.counter));
        match best {
            Some((_, pkg)) => self.for_repo(Some(&pkg.repo)).rewrite_dep_atom(atom),
            None => atom.clone(),
        }
    }

    /// Returns the post-updates effective `(Cpv, Slot)` for an installed VDB package.
    pub(crate) fn effective_vdb_cpv_slot(&self, vdb: &VdbPkg) -> (Cpv, Slot) {
        self.for_repo(Some(&vdb.repo)).effective_vdb_cpv_slot(vdb)
    }

    /// Returns the post-updates effective `(Cpv, Slot)` for a binary package.
    pub(crate) fn effective_binpkg_cpv_slot(&self, pkg: &BinpkgEntry) -> (Cpv, Slot) {
        self.for_repo(Some(&pkg.repo))
            .effective_binpkg_cpv_slot(pkg)
    }

    /// Returns all known pre-move CPN aliases that map onto `target` under any
    /// configured repository's `move` directives (O(1) precomputed lookup).
    pub(crate) fn reverse_move_aliases(&self, target: &Cpn) -> BTreeSet<Cpn> {
        let mut out = BTreeSet::new();
        out.insert(target.clone());
        if let Some(olds) = self.reverse_moves.get(target) {
            out.extend(olds.iter().cloned());
        }
        out
    }
}

/// Applies chronological `move` and `slotmove` directives from `updates` to `atom`.
pub(crate) fn rewrite_dep_atom(updates: &IndexedUpdates, atom: &DepAtom) -> DepAtom {
    updates.rewrite_dep_atom(atom)
}

fn rewrite_slot_dep(sd: &SlotDep, old_slot: &Slot, new_slot: &Slot) -> SlotDep {
    let apply_sub = |cur_ss: &str| -> String {
        if old_slot.subslot.is_none() && new_slot.subslot.is_none() {
            // Match Portage `update_dbentry`: implicit sub-slot equal to the
            // old main slot moves along with it (`:0/0=` -> `:1/1=`), while a
            // distinct explicit sub-slot (`:0/75=`) is preserved (`:1/75=`).
            if cur_ss == old_slot.slot {
                new_slot.slot.clone()
            } else {
                cur_ss.to_owned()
            }
        } else {
            new_slot.effective_subslot().to_owned()
        }
    };
    match sd {
        SlotDep::Exact(s, None) if old_slot.subslot.is_none() && *s == old_slot.slot => {
            SlotDep::Exact(new_slot.slot.clone(), new_slot.subslot.clone())
        }
        SlotDep::SlotEqual(s) if old_slot.subslot.is_none() && *s == old_slot.slot => {
            SlotDep::SlotEqual(new_slot.slot.clone())
        }
        SlotDep::Exact(s, Some(ss))
            if *s == old_slot.slot
                && old_slot
                    .subslot
                    .as_deref()
                    .is_none_or(|want| want == ss.as_str()) =>
        {
            SlotDep::Exact(new_slot.slot.clone(), Some(apply_sub(ss)))
        }
        SlotDep::SlotSubslotEqual(s, ss)
            if *s == old_slot.slot
                && old_slot
                    .subslot
                    .as_deref()
                    .is_none_or(|want| want == ss.as_str()) =>
        {
            SlotDep::SlotSubslotEqual(new_slot.slot.clone(), apply_sub(ss))
        }
        other => other.clone(),
    }
}

/// Applies `updates` in-place to every `DepAtom` inside a parsed `DepExpr`.
pub(crate) fn rewrite_dep_expr(updates: &IndexedUpdates, expr: &mut DepExpr<DepAtom>) {
    updates.rewrite_dep_expr(expr);
}

/// Builds a `Cpn -> Vec<binpkg_idx>` map keyed by post-`updates` CPN when
/// `updates` is non-empty; returns `None` when `updates` is empty.
pub(crate) fn build_effective_binpkg_index(
    updates: &ScopedUpdates,
    binpkgs: &BinpkgIndex,
) -> Option<HashMap<Cpn, Vec<usize>>> {
    if updates.is_empty() {
        return None;
    }
    let mut map: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(binpkgs.by_cpn.len());
    for (idx, pkg) in binpkgs.packages.iter().enumerate() {
        let repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let eff_cpn = updates.for_repo(repo).rewrite_cpn(&pkg.cpn);
        map.entry(eff_cpn).or_default().push(idx);
    }
    Some(map)
}

/// Returns the binary package indices matching effective `cpn`.
pub(crate) fn binpkg_indices_for_effective_cpn<'a>(
    binpkgs: &'a BinpkgIndex,
    effective_by_cpn: Option<&'a HashMap<Cpn, Vec<usize>>>,
    cpn: &Cpn,
) -> &'a [usize] {
    match effective_by_cpn {
        Some(map) => map.get(cpn).map(Vec::as_slice).unwrap_or(&[]),
        None => binpkgs.by_cpn.get(cpn).map(Vec::as_slice).unwrap_or(&[]),
    }
}

/// Builds a `Cpn -> Vec<vdb_idx>` map keyed by post-`updates` CPN when `updates`
/// is non-empty; returns `None` when `updates` is empty (zero allocation fast path).
pub(crate) fn build_effective_vdb_index(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
) -> Option<HashMap<Cpn, Vec<usize>>> {
    if updates.is_empty() {
        return None;
    }
    let mut map: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(vdb.by_cpn.len());
    for (idx, pkg) in vdb.packages.iter().enumerate() {
        let repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let eff_cpn = updates.for_repo(repo).rewrite_cpn(&pkg.cpn);
        map.entry(eff_cpn).or_default().push(idx);
    }
    Some(map)
}

/// Returns the VDB package indices matching effective `cpn`.
pub(crate) fn vdb_indices_for_effective_cpn<'a>(
    vdb: &'a VdbIndex,
    effective_by_cpn: Option<&'a HashMap<Cpn, Vec<usize>>>,
    cpn: &Cpn,
) -> &'a [usize] {
    match effective_by_cpn {
        Some(map) => map.get(cpn).map(Vec::as_slice).unwrap_or(&[]),
        None => vdb.by_cpn.get(cpn).map(Vec::as_slice).unwrap_or(&[]),
    }
}

/// Selects the single canonical VDB index for `(cpn, slot)` using strictly
/// highest `COUNTER` (matching Portage `_emerge/FakeVartree.py:361-367` /
/// `PackageVirtualDbapi.py:110-128`), with deterministic `(version, vdb_idx)`
/// tie-breaking, preventing duplicate same-slot VDB entries from creating ghost
/// solvables or inconsistent slot lookups.
pub(crate) fn canonical_vdb_idx(
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    effective_by_cpn: Option<&HashMap<Cpn, Vec<usize>>>,
    cpn: &Cpn,
    slot: &str,
) -> Option<usize> {
    vdb_indices_for_effective_cpn(vdb, effective_by_cpn, cpn)
        .iter()
        .copied()
        .filter(|&vi| {
            let p = &vdb.packages[vi];
            if updates.is_empty() {
                p.slot.slot == slot
            } else {
                updates.effective_vdb_cpv_slot(p).1.slot == slot
            }
        })
        .max_by(|&a, &b| {
            let pa = &vdb.packages[a];
            let pb = &vdb.packages[b];
            pa.counter
                .cmp(&pb.counter)
                .then_with(|| pa.cpv.version.cmp(&pb.cpv.version))
                .then_with(|| a.cmp(&b))
        })
}
