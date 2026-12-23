//! Fetch effects: one keyed effect per destination file, built through the
//! kernel [`EffectPlan`] so duplicate distfiles merge owners and conflicting
//! digests fail fast. Shared by `--dry-run` and real runs.

use std::path::PathBuf;

use mortis_kernel::{Effect, EffectCollision, EffectKey, EffectPlan};
use mortis_plan::{Digests, FetchManifest, ItemKind};

/// Download-and-verify intent for one destination path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchEffect {
    /// Manifest section.
    pub kind: ItemKind,
    /// Absolute destination path (canonical key).
    pub dest: PathBuf,
    /// Candidate URLs in try order.
    pub candidates: Vec<String>,
    /// Expected size.
    pub size: Option<u64>,
    /// Expected digests.
    pub digests: Digests,
    /// Referencing CPVs.
    pub owners: Vec<String>,
}

impl Effect for FetchEffect {
    fn key(&self) -> EffectKey {
        EffectKey::new("fetch", self.dest.to_string_lossy())
    }

    fn same_content(&self, other: &Self) -> bool {
        self.size == other.size && self.digests == other.digests
    }

    fn absorb(&mut self, duplicate: Self) {
        self.owners.extend(duplicate.owners);
    }
}

/// Builds the deterministic fetch plan for a manifest.
pub fn plan(_manifest: &FetchManifest) -> Result<EffectPlan<FetchEffect>, EffectCollision> {
    todo!("fetch: mirror/layout candidate ordering, RESTRICT handling")
}
