//! Parser and pure translation helpers for `<repo>/profiles/updates/*`
//! (`move` and `slotmove` directives per PMS §5.2.9 / Portage `update.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, Cpv, DepAtom, Slot};

use crate::StoreError;

use super::parse::read_lossy;

/// One parsed directive from `<repo>/profiles/updates/<Q>Q-<YYYY>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateEntry {
    /// `move <old_cpn> <new_cpn>` — package rename or category move.
    Move {
        /// Original `category/package`.
        old: Cpn,
        /// Replacement `category/package`.
        new: Cpn,
    },
    /// `slotmove <atom> <old_slot> <new_slot>` — slot rename for matching packages.
    SlotMove {
        /// Package dependency atom selecting affected packages.
        atom: Box<DepAtom>,
        /// Previous `SLOT` value.
        old_slot: Slot,
        /// Replacement `SLOT` value.
        new_slot: Slot,
    },
}

/// Parsed `<repo>/profiles/updates/*` history across configured repositories,
/// ordered chronologically (`(year, quarter)`) per repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoUpdates {
    /// Ordered update directives.
    pub entries: Vec<UpdateEntry>,
}

impl RepoUpdates {
    /// Returns `true` when no update directives were loaded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of update directives.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Parses update directives from the text of one `profiles/updates` file,
    /// skipping blank lines, `#` comments, and malformed entries.
    pub fn parse_str(text: &str) -> Vec<UpdateEntry> {
        let mut out = Vec::new();
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            match parts.next() {
                Some("move") => {
                    if let (Some(old_s), Some(new_s), None) =
                        (parts.next(), parts.next(), parts.next())
                        && let (Ok(old), Ok(new)) = (old_s.parse::<Cpn>(), new_s.parse::<Cpn>())
                        && old != new
                    {
                        out.push(UpdateEntry::Move { old, new });
                    }
                }
                Some("slotmove") => {
                    if let (Some(atom_s), Some(old_s), Some(new_s), None) =
                        (parts.next(), parts.next(), parts.next(), parts.next())
                        && let (Ok(atom), Ok(old_slot), Ok(new_slot)) = (
                            atom_s.parse::<DepAtom>(),
                            old_s.parse::<Slot>(),
                            new_s.parse::<Slot>(),
                        )
                        && !atom.blocker.is_blocker()
                        && old_slot != new_slot
                    {
                        out.push(UpdateEntry::SlotMove {
                            atom: Box::new(atom),
                            old_slot,
                            new_slot,
                        });
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Loads all `<Q>Q-<YYYY>` update files from one repository's
    /// `<repo>/profiles/updates` directory in chronological `(year, quarter)` order.
    pub fn load_repo_dir(updates_dir: &Path) -> Result<Vec<UpdateEntry>, StoreError> {
        let rd = match fs::read_dir(updates_dir) {
            Ok(rd) => rd,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(Vec::new());
            }
            Err(source) => {
                return Err(StoreError::Io {
                    path: updates_dir.to_path_buf(),
                    source,
                });
            }
        };

        let mut files: Vec<((u32, u8), PathBuf)> = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(key) = parse_update_filename(name_str)
                && entry.path().is_file()
            {
                files.push((key, entry.path()));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut out = Vec::new();
        for (_, path) in files {
            let text = read_lossy(&path)?;
            out.extend(Self::parse_str(&text));
        }
        Ok(out)
    }

    /// Combines update directives scoped to `repo` and its direct (non-transitive)
    /// `masters` in `[direct masters..., repo]` order, preventing unrelated
    /// overlays' moves/slotmoves from leaking across repositories.
    pub fn scoped_for_repo(
        by_repo: &BTreeMap<String, Self>,
        direct_masters: &[String],
        repo: &str,
    ) -> Self {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        for master in direct_masters {
            if seen.insert(master.as_str())
                && let Some(u) = by_repo.get(master)
            {
                entries.extend(u.entries.iter().cloned());
            }
        }
        if seen.insert(repo)
            && let Some(u) = by_repo.get(repo)
        {
            entries.extend(u.entries.iter().cloned());
        }
        Self { entries }
    }

    /// Applies all `move` directives sequentially to `cpn` (resolving chained
    /// moves `A -> B -> C` transitively in chronological order).
    pub fn rewrite_cpn(&self, cpn: &Cpn) -> Cpn {
        let mut cur = cpn.clone();
        for entry in &self.entries {
            if let UpdateEntry::Move { old, new } = entry
                && cur == *old
            {
                cur = new.clone();
            }
        }
        cur
    }

    /// Applies all `move` directives sequentially to `cpv`, preserving its version.
    pub fn rewrite_cpv(&self, cpv: &Cpv) -> Cpv {
        let moved = self.rewrite_cpn(&cpv.cpn());
        Cpv {
            category: moved.category,
            package: moved.package,
            version: cpv.version.clone(),
        }
    }

    /// Applies interleaved `move` and `slotmove` directives in chronological
    /// order to `(cpv, slot)` and returns the resulting [`Slot`].
    pub fn rewrite_slot(&self, cpv: &Cpv, slot: &Slot) -> Slot {
        let mut cur_cpv = cpv.clone();
        let mut cur_slot = slot.clone();
        for entry in &self.entries {
            match entry {
                UpdateEntry::Move { old, new } => {
                    if cur_cpv.category == old.category && cur_cpv.package == old.package {
                        cur_cpv.category = new.category.clone();
                        cur_cpv.package = new.package.clone();
                    }
                }
                UpdateEntry::SlotMove {
                    atom,
                    old_slot,
                    new_slot,
                } => {
                    if atom.matches_cpv(&cur_cpv) && slot_matches_old(&cur_slot, old_slot) {
                        cur_slot = apply_slot_move(&cur_slot, old_slot, new_slot);
                    }
                }
            }
        }
        cur_slot
    }
}

fn slot_matches_old(cur: &Slot, old: &Slot) -> bool {
    if cur.slot != old.slot {
        return false;
    }
    match &old.subslot {
        None => true,
        Some(sub) => cur.effective_subslot() == sub.as_str(),
    }
}

fn apply_slot_move(cur: &Slot, old: &Slot, new: &Slot) -> Slot {
    if old.subslot.is_none() && new.subslot.is_none() {
        // Match Portage `dbapi/__init__.py::move_slot_ent`: preserve `subslot`
        // only when distinct from both the old and new main slots (`0/0 -> 1`,
        // `0/1 -> 1`, `0/foo -> 1/foo`).
        let subslot = cur
            .subslot
            .as_deref()
            .filter(|&sub| sub != cur.slot && sub != new.slot)
            .map(str::to_owned);
        Slot {
            slot: new.slot.clone(),
            subslot,
        }
    } else {
        new.clone()
    }
}

/// Parses Portage quarterly update filenames (`^[1-4]Q-[0-9]{4}$`) into `(year, quarter)`.
fn parse_update_filename(name: &str) -> Option<(u32, u8)> {
    let bytes = name.as_bytes();
    if bytes.len() != 7 || bytes[1] != b'Q' || bytes[2] != b'-' {
        return None;
    }
    let quarter = match bytes[0] {
        b'1'..=b'4' => bytes[0] - b'0',
        _ => return None,
    };
    let year_str = &name[3..7];
    if !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: u32 = year_str.parse().ok()?;
    Some((year, quarter))
}

#[cfg(test)]
mod tests {
    use super::super::tests::TempRoot;
    use super::*;

    #[test]
    fn parses_chronological_updates_and_rewrites_chained_moves_and_slotmoves() {
        let tmp = TempRoot::new("updates");
        tmp.write(
            "updates/4Q-2023",
            concat!(
                "# late 2023\n",
                "move dev-libs/old-a dev-libs/mid-b\n",
                "slotmove >=dev-libs/mid-b-2.0 0 2\n",
            ),
        );
        tmp.write(
            "updates/1Q-2024",
            concat!(
                "move dev-libs/mid-b dev-libs/new-c\n",
                "slotmove dev-libs/new-c 2 2/20\n",
                "invalid line ignored\n",
                "move bad-cpn dev-libs/x\n",
                "slotmove !dev-libs/blocker 0 1\n",
            ),
        );
        tmp.write("updates/README", "move dev-libs/new-c dev-libs/ignored\n");
        tmp.write("updates/5Q-2024", "move dev-libs/new-c dev-libs/ignored\n");

        let entries = RepoUpdates::load_repo_dir(&tmp.0.join("updates")).unwrap();
        assert_eq!(entries.len(), 4);
        let updates = RepoUpdates { entries };

        let old_cpn: Cpn = "dev-libs/old-a".parse().unwrap();
        assert_eq!(updates.rewrite_cpn(&old_cpn).to_string(), "dev-libs/new-c");

        let cpv_v2: Cpv = "dev-libs/old-a-2.5".parse().unwrap();
        assert_eq!(
            updates.rewrite_cpv(&cpv_v2).to_string(),
            "dev-libs/new-c-2.5"
        );
        let s0: Slot = "0".parse().unwrap();
        assert_eq!(updates.rewrite_slot(&cpv_v2, &s0).to_string(), "2/20");

        // Version 1.0 does not match `>=dev-libs/mid-b-2.0`, so its slot stays `0`.
        let cpv_v1: Cpv = "dev-libs/old-a-1.0".parse().unwrap();
        assert_eq!(updates.rewrite_slot(&cpv_v1, &s0).to_string(), "0");
    }

    #[test]
    fn slotmove_preserves_subslot_only_when_distinct_from_old_and_new_slot() {
        let updates = RepoUpdates {
            entries: RepoUpdates::parse_str("slotmove dev-libs/foo 0 1\n"),
        };
        let cpv: Cpv = "dev-libs/foo-1.0".parse().unwrap();
        assert_eq!(
            updates
                .rewrite_slot(&cpv, &"0".parse().unwrap())
                .to_string(),
            "1"
        );
        assert_eq!(
            updates
                .rewrite_slot(&cpv, &"0/0".parse().unwrap())
                .to_string(),
            "1"
        );
        assert_eq!(
            updates
                .rewrite_slot(&cpv, &"0/1".parse().unwrap())
                .to_string(),
            "1"
        );
        assert_eq!(
            updates
                .rewrite_slot(&cpv, &"0/foo".parse().unwrap())
                .to_string(),
            "1/foo"
        );
        assert_eq!(
            updates
                .rewrite_slot(&cpv, &"0/7".parse().unwrap())
                .to_string(),
            "1/7"
        );
    }
}
