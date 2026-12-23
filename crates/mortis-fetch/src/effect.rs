//! Fetch effects: one keyed effect per destination file, built through the
//! kernel [`EffectPlan`] so duplicate entries merge owners and conflicting
//! digests fail fast. The same plan drives `--dry-run` and real runs.

use std::path::PathBuf;

use mortis_kernel::{Effect, EffectCollision, EffectKey, EffectPlan};
use mortis_plan::{Digests, FetchManifest, ItemKind, SignaturePolicy};

/// Portage's in-progress suffix for distfiles (`fetch.py` `_download_suffix`).
pub const DISTFILE_TEMP_SUFFIX: &str = ".__download__";
/// Portage's in-progress suffix for binpkgs (`BinpkgFetcher.pkg_path`).
pub const BINPKG_TEMP_SUFFIX: &str = ".partial";

/// Where a candidate URL comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Candidate {
    /// A `GENTOO_MIRRORS` base URL; the path depends on its `layout.conf`.
    Mirror(String),
    /// A concrete URL (upstream, thirdpartymirror expansion, or binhost).
    Direct(String),
}

/// Download-and-verify intent for one destination path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchEffect {
    /// Manifest section.
    pub kind: ItemKind,
    /// Distfile name or binpkg CPV (report name).
    pub name: String,
    /// Absolute destination path (canonical key).
    pub dest: PathBuf,
    /// Candidates in Portage try order.
    pub candidates: Vec<Candidate>,
    /// Expected size.
    pub size: Option<u64>,
    /// Expected digests.
    pub digests: Digests,
    /// `RESTRICT=fetch`: missing files are reported for manual download.
    pub fetch_restricted: bool,
    /// Binpkg signature policy (`Ignore` for distfiles).
    pub signature: SignaturePolicy,
    /// Modification time to apply after landing (binpkg `_mtime_`).
    pub mtime: Option<i64>,
    /// Referencing CPVs.
    pub owners: Vec<String>,
}

impl FetchEffect {
    /// Portage-compatible in-progress path next to `dest`.
    pub fn temp_path(&self) -> PathBuf {
        let suffix = match self.kind {
            ItemKind::Distfile => DISTFILE_TEMP_SUFFIX,
            ItemKind::Binpkg => BINPKG_TEMP_SUFFIX,
        };
        let mut os = self.dest.clone().into_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }

    /// Path whose Portage lock guards this download: distfiles lock the final
    /// name (`fetch.py`), binpkgs the `.partial` path (`BinpkgFetcher`).
    pub fn lock_target(&self) -> PathBuf {
        match self.kind {
            ItemKind::Distfile => self.dest.clone(),
            ItemKind::Binpkg => self.temp_path(),
        }
    }
}

impl Effect for FetchEffect {
    fn key(&self) -> EffectKey {
        EffectKey::new("fetch", self.dest.to_string_lossy())
    }

    fn same_content(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.size == other.size
            && self.digests == other.digests
            && self.signature == other.signature
            && self.mtime == other.mtime
    }

    fn absorb(&mut self, duplicate: Self) {
        self.fetch_restricted &= duplicate.fetch_restricted;
        for owner in duplicate.owners {
            if !self.owners.contains(&owner) {
                self.owners.push(owner);
            }
        }
        for c in duplicate.candidates {
            if !self.candidates.contains(&c) {
                self.candidates.push(c);
            }
        }
    }
}

/// Builds the deterministic effect plan for `manifest`.
///
/// Distfile order follows `fetch.py:1125-1192`: `local_mirrors` (always
/// eligible, even under `RESTRICT=mirror`/`fetch`) followed by
/// `GENTOO_MIRRORS` (skipped under `RESTRICT=mirror` or `RESTRICT=fetch`),
/// then `uris` — or `uris` first under `RESTRICT=primaryuri`. `uris` are
/// taken verbatim: the plan source already applied Portage's per-URI rules
/// (`mirror://` expansion, `fetch+`/`mirror+`).
pub fn plan(manifest: &FetchManifest) -> Result<EffectPlan<FetchEffect>, EffectCollision> {
    let settings = &manifest.settings;
    let mut plan = EffectPlan::default();
    for d in &manifest.distfiles {
        let direct = d.uris.iter().cloned().map(Candidate::Direct);
        let mut mirrors: Vec<_> = settings
            .local_mirrors
            .iter()
            .cloned()
            .map(Candidate::Mirror)
            .collect();
        if !d.restrict.mirror && !d.restrict.fetch {
            mirrors.extend(settings.mirrors.iter().cloned().map(Candidate::Mirror));
        }
        let candidates = if d.restrict.primaryuri {
            direct.chain(mirrors).collect()
        } else {
            mirrors.into_iter().chain(direct).collect()
        };
        let effect = FetchEffect {
            kind: ItemKind::Distfile,
            name: d.filename.clone(),
            dest: settings.distdir.join(&d.filename),
            candidates,
            // Zero-byte distfiles are always invalid: Portage drops their digests.
            size: d.size.filter(|&s| s > 0),
            digests: if d.size == Some(0) {
                Digests::new()
            } else {
                d.digests.clone()
            },
            fetch_restricted: d.restrict.fetch,
            signature: SignaturePolicy::Ignore,
            mtime: None,
            owners: d.owners.clone(),
        };
        plan.insert(&format!("distfile {}", d.filename), effect)?;
    }
    for b in &manifest.binpkgs {
        let effect = FetchEffect {
            kind: ItemKind::Binpkg,
            name: b.cpv.clone(),
            dest: settings.pkgdir.join(&b.path),
            candidates: b.uris.iter().cloned().map(Candidate::Direct).collect(),
            size: b.size,
            digests: b.digests.clone(),
            fetch_restricted: false,
            signature: b.signature,
            mtime: b.mtime,
            owners: vec![b.cpv.clone()],
        };
        plan.insert(&format!("binpkg {}", b.cpv), effect)?;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(restrict: &str) -> FetchManifest {
        FetchManifest::from_json(&format!(
            r#"{{"schema_version":1,
            "settings":{{"distdir":"/d","pkgdir":"/p","local_mirrors":["https://loc"],"mirrors":["https://m1","https://m2"]}},
            "distfiles":[{{"filename":"a.tgz","size":3,"digests":{{"BLAKE2B":"aa"}},
                "uris":["https://up/a.tgz"],"restrict":{restrict},"owners":["x/a-1"]}}],
            "binpkgs":[{{"cpv":"x/b-1","binhost":"h","uris":["https://bh/x/b/b-1-1.gpkg.tar"],
                "path":"x/b/b-1-1.gpkg.tar","size":9,"digests":{{"SHA512":"bb"}},"mtime":5}}]}}"#
        ))
        .unwrap()
    }

    fn candidates(restrict: &str) -> Vec<Candidate> {
        let plan = plan(&manifest(restrict)).unwrap();
        plan.iter().next().unwrap().candidates.clone()
    }

    #[test]
    fn candidate_order_follows_restrict() {
        let m = |s: &str| Candidate::Mirror(s.into());
        let loc = m("https://loc");
        let up = Candidate::Direct("https://up/a.tgz".into());
        assert_eq!(
            candidates("{}"),
            [loc.clone(), m("https://m1"), m("https://m2"), up.clone()]
        );
        assert_eq!(
            candidates(r#"{"primaryuri":true}"#),
            [up.clone(), loc.clone(), m("https://m1"), m("https://m2")]
        );
        assert_eq!(candidates(r#"{"mirror":true}"#), [loc.clone(), up.clone()]);
        assert_eq!(candidates(r#"{"fetch":true}"#), [loc, up]);
    }

    #[test]
    fn paths_suffixes_and_lock_targets() {
        let plan = plan(&manifest("{}")).unwrap();
        let effects = plan.into_effects();
        let (dist, bin) = (&effects[0], &effects[1]);
        assert_eq!(dist.temp_path(), PathBuf::from("/d/a.tgz.__download__"));
        assert_eq!(dist.lock_target(), PathBuf::from("/d/a.tgz"));
        assert_eq!(bin.dest, PathBuf::from("/p/x/b/b-1-1.gpkg.tar"));
        assert_eq!(
            bin.lock_target(),
            PathBuf::from("/p/x/b/b-1-1.gpkg.tar.partial")
        );
        assert_eq!(bin.mtime, Some(5));
    }

    #[test]
    fn duplicates_merge_and_conflicts_fail_fast() {
        let mut m = manifest("{}");
        let mut dup = m.distfiles[0].clone();
        dup.owners = vec!["y/c-2".into()];
        m.distfiles.push(dup.clone());
        let plan = plan(&m).unwrap();
        assert_eq!(plan.iter().next().unwrap().owners, ["x/a-1", "y/c-2"]);

        dup.digests.insert("BLAKE2B".into(), "ff".into());
        m.distfiles.push(dup);
        let err = super::plan(&m).unwrap_err();
        assert_eq!(err.first, "distfile a.tgz");

        let mut mb = manifest("{}");
        let mut b2 = mb.binpkgs[0].clone();
        b2.signature = SignaturePolicy::Required;
        mb.binpkgs.push(b2);
        assert!(super::plan(&mb).is_err());

        let mut mb2 = manifest("{}");
        let mut b3 = mb2.binpkgs[0].clone();
        b3.mtime = Some(99);
        mb2.binpkgs.push(b3);
        assert!(super::plan(&mb2).is_err());
    }
}
