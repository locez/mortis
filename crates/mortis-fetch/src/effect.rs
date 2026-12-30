//! Fetch effects: one keyed effect per destination file, built through the
//! kernel [`EffectPlan`] so duplicate entries merge owners and conflicting
//! digests fail fast. The same plan drives `--dry-run` and real runs.

use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use mortis_kernel::{Effect, EffectCollision, EffectKey, EffectPlan};
use mortis_plan::{Digests, FetchManifest, ItemKind, SignaturePolicy};
use mortis_store::digest::DigestPolicy;

/// Portage's in-progress suffix for distfiles (`fetch.py` `_download_suffix`).
pub const DISTFILE_TEMP_SUFFIX: &str = ".__download__";
/// Portage's in-progress suffix for binpkgs (`BinpkgFetcher.pkg_path`).
pub const BINPKG_TEMP_SUFFIX: &str = ".partial";

/// Failure while validating and planning a [`FetchManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchPlanError {
    /// Two manifest entries target the same destination with conflicting metadata.
    Collision(EffectCollision),
    /// A distfile filename, binpkg path, or containment root is invalid or escapes containment.
    InvalidPath {
        /// Manifest item identifier (e.g. `"distfile ../pwn"` or `"binpkg cat/pkg-1"`).
        item: String,
        /// Rejected path value.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
}

impl fmt::Display for FetchPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Collision(c) => fmt::Display::fmt(c, f),
            Self::InvalidPath { item, path, reason } => {
                write!(f, "invalid path for {item} ({}): {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for FetchPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Collision(c) => Some(c),
            Self::InvalidPath { .. } => None,
        }
    }
}

impl From<EffectCollision> for FetchPlanError {
    fn from(c: EffectCollision) -> Self {
        Self::Collision(c)
    }
}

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
    /// Containment root directory (`DISTDIR` for distfiles, `PKGDIR` for binpkgs).
    pub root: PathBuf,
    /// Destination path contained under [`Self::root`].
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
    /// Suppresses `.netrc` / `Authorization` attachment for cross-origin
    /// binhost `Packages` `URI:` overrides (`SEC-7`).
    pub cross_origin: bool,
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

    /// Digest strength policy for this item: distfiles enforce at least one
    /// strong digest (`BLAKE2B`/`SHA512`/`SHA256`), whereas legacy binhost
    /// `Packages` indexes may carry `SHA1`/`MD5` only.
    pub(crate) fn digest_policy(&self) -> DigestPolicy {
        match self.kind {
            ItemKind::Distfile => DigestPolicy::StrongRequired,
            ItemKind::Binpkg => DigestPolicy::AllowLegacyWeak,
        }
    }
}

impl Effect for FetchEffect {
    fn key(&self) -> EffectKey {
        EffectKey::new("fetch", self.dest.to_string_lossy())
    }

    fn same_content(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.root == other.root
            && self.size == other.size
            && self.digests == other.digests
            && self.signature == other.signature
            && self.mtime == other.mtime
    }

    fn absorb(&mut self, duplicate: Self) {
        self.fetch_restricted &= duplicate.fetch_restricted;
        self.cross_origin |= duplicate.cross_origin;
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

/// Validates that a containment root (`DISTDIR` / `PKGDIR`) is non-empty and
/// contains no NUL bytes.
pub(crate) fn validate_root(root: &Path) -> Result<(), String> {
    let bytes = root.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err("containment root directory must not be empty".into());
    }
    if bytes.contains(&0) {
        return Err("containment root directory must not contain NUL bytes".into());
    }
    Ok(())
}

/// Validates that `filename` is strictly a single `Component::Normal`
/// (no `/`, `\`, `.`, `..`, or NUL).
pub(crate) fn validate_distfile_name(filename: &str) -> Result<(), String> {
    if filename.is_empty() {
        return Err("distfile filename must not be empty".into());
    }
    if filename.contains('\0') {
        return Err("distfile filename must not contain NUL".into());
    }
    if filename.contains('/') || filename.contains('\\') {
        return Err("distfile filename must not contain path separators".into());
    }
    if filename == "." || filename == ".." {
        return Err("distfile filename must not be '.' or '..'".into());
    }
    let mut comps = Path::new(filename).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err("distfile filename must be a single normal path component".into()),
    }
}

/// Validates that `path` is strictly relative and composed exclusively of
/// `Component::Normal` segments (no leading/trailing `/`, empty segments, `.`,
/// `..`, `\`, or NUL).
pub(crate) fn validate_relative_normal_path(path: &Path) -> Result<(), String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err("path must not be empty".into());
    }
    if bytes.contains(&0) {
        return Err("path must not contain NUL".into());
    }
    if bytes.contains(&b'\\') {
        return Err("path must not contain backslashes".into());
    }
    if bytes.starts_with(b"/") {
        return Err("path must be relative (no leading '/')".into());
    }
    if bytes.ends_with(b"/") {
        return Err("path must not end with '/'".into());
    }
    for seg in bytes.split(|&b| b == b'/') {
        if seg.is_empty() {
            return Err("path must not contain empty segments".into());
        }
        if seg == b"." || seg == b".." {
            return Err("path must not contain '.' or '..' segments".into());
        }
    }
    let mut count = 0usize;
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err("path must contain only normal relative components".into());
        }
        count += 1;
    }
    if count == 0 {
        return Err("path must contain at least one normal component".into());
    }
    Ok(())
}

/// Validates an explicit `Binpkg.base_dir` root: non-empty, no NUL bytes,
/// absolute, and containing no `.` or `..` segments.
fn validate_base_dir(dir: &Path) -> Result<(), String> {
    validate_root(dir)?;
    if !dir.is_absolute() {
        return Err("binpkg base_dir must be an absolute path".into());
    }
    if dir
        .as_os_str()
        .as_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
        || dir
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("binpkg base_dir must not contain '.' or '..' components".into());
    }
    Ok(())
}

/// Builds the deterministic effect plan for `manifest`.
///
/// `allowed_pkgdirs` enumerates trusted `binrepos.conf` `location` roots that
/// may be referenced by [`mortis_plan::Binpkg::base_dir`]; any `base_dir` not
/// matching an entry in `allowed_pkgdirs` fails closed with
/// [`FetchPlanError::InvalidPath`].
///
/// Distfile order follows `fetch.py:1125-1192`: `local_mirrors` (always
/// eligible, even under `RESTRICT=mirror`/`fetch`) followed by
/// `GENTOO_MIRRORS` (skipped under `RESTRICT=mirror` or `RESTRICT=fetch`),
/// then `uris` — or `uris` first under `RESTRICT=primaryuri`. `uris` are
/// taken verbatim: the plan source already applied Portage's per-URI rules
/// (`mirror://` expansion, `fetch+`/`mirror+`).
pub fn plan(
    manifest: &FetchManifest,
    allowed_pkgdirs: &[PathBuf],
) -> Result<EffectPlan<FetchEffect>, FetchPlanError> {
    let settings = &manifest.settings;
    if !manifest.distfiles.is_empty() {
        validate_root(&settings.distdir).map_err(|reason| FetchPlanError::InvalidPath {
            item: "settings.distdir".into(),
            path: settings.distdir.clone(),
            reason,
        })?;
    }
    if manifest.binpkgs.iter().any(|b| b.base_dir.is_none()) {
        validate_root(&settings.pkgdir).map_err(|reason| FetchPlanError::InvalidPath {
            item: "settings.pkgdir".into(),
            path: settings.pkgdir.clone(),
            reason,
        })?;
    }
    let mut plan = EffectPlan::default();
    for d in &manifest.distfiles {
        let item = format!("distfile {}", d.filename);
        validate_distfile_name(&d.filename).map_err(|reason| FetchPlanError::InvalidPath {
            item: item.clone(),
            path: PathBuf::from(&d.filename),
            reason,
        })?;
        let dest = settings.distdir.join(&d.filename);
        if !dest.starts_with(&settings.distdir) || dest.parent() != Some(settings.distdir.as_path())
        {
            return Err(FetchPlanError::InvalidPath {
                item,
                path: dest,
                reason: format!("escapes distdir {}", settings.distdir.display()),
            });
        }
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
            root: settings.distdir.clone(),
            dest,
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
            cross_origin: false,
            owners: d.owners.clone(),
        };
        plan.insert(&item, effect)?;
    }
    for b in &manifest.binpkgs {
        let item = format!("binpkg {}", b.cpv);
        validate_relative_normal_path(&b.path).map_err(|reason| FetchPlanError::InvalidPath {
            item: item.clone(),
            path: b.path.clone(),
            reason,
        })?;
        let root = match &b.base_dir {
            Some(dir) => {
                validate_base_dir(dir).map_err(|reason| FetchPlanError::InvalidPath {
                    item: item.clone(),
                    path: dir.clone(),
                    reason,
                })?;
                if !allowed_pkgdirs.iter().any(|allowed| allowed == dir) {
                    return Err(FetchPlanError::InvalidPath {
                        item: item.clone(),
                        path: dir.clone(),
                        reason: "binpkg base_dir is not in allowed_pkgdirs".into(),
                    });
                }
                dir
            }
            None => &settings.pkgdir,
        };
        let dest = root.join(&b.path);
        if !dest.starts_with(root) || dest == *root {
            return Err(FetchPlanError::InvalidPath {
                item,
                path: dest,
                reason: format!("escapes binpkg root {}", root.display()),
            });
        }
        let effect = FetchEffect {
            kind: ItemKind::Binpkg,
            name: b.cpv.clone(),
            root: root.clone(),
            dest,
            candidates: b.uris.iter().cloned().map(Candidate::Direct).collect(),
            size: b.size,
            digests: b.digests.clone(),
            fetch_restricted: false,
            signature: b.signature,
            mtime: b.mtime,
            cross_origin: b.cross_origin,
            owners: vec![b.cpv.clone()],
        };
        plan.insert(&item, effect)?;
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
        let plan = plan(&manifest(restrict), &[]).unwrap();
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
        let plan = plan(&manifest("{}"), &[]).unwrap();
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
        let plan = plan(&m, &[]).unwrap();
        assert_eq!(plan.iter().next().unwrap().owners, ["x/a-1", "y/c-2"]);

        dup.digests.insert("BLAKE2B".into(), "ff".into());
        m.distfiles.push(dup);
        let err = super::plan(&m, &[]).unwrap_err();
        assert!(
            matches!(err, FetchPlanError::Collision(ref c) if c.first == "distfile a.tgz"),
            "{err:?}"
        );

        let mut mb = manifest("{}");
        let mut b2 = mb.binpkgs[0].clone();
        b2.signature = SignaturePolicy::Required;
        mb.binpkgs.push(b2);
        assert!(matches!(
            super::plan(&mb, &[]),
            Err(FetchPlanError::Collision(_))
        ));

        let mut mb2 = manifest("{}");
        let mut b3 = mb2.binpkgs[0].clone();
        b3.mtime = Some(99);
        mb2.binpkgs.push(b3);
        assert!(matches!(
            super::plan(&mb2, &[]),
            Err(FetchPlanError::Collision(_))
        ));
    }

    #[test]
    fn rejects_traversal_absolute_and_malformed_paths() {
        for bad_dist in [
            "",
            ".",
            "..",
            "/etc/cron.d/pwn",
            "../../../../etc/cron.d/pwn",
            "sub/a.tgz",
            "a.tgz/",
            "a\\b.tgz",
            "a\0.tgz",
        ] {
            let mut m = manifest("{}");
            m.distfiles[0].filename = bad_dist.into();
            assert!(
                matches!(
                    super::plan(&m, &[]),
                    Err(FetchPlanError::InvalidPath { .. })
                ),
                "distfile {bad_dist:?} must be rejected"
            );
        }

        for bad_bin in [
            "",
            ".",
            "..",
            "/etc/cron.d/pwn",
            "../../../../etc/cron.d/pwn",
            "x/../../etc/cron.d/pwn",
            "x/./b.gpkg.tar",
            "./b.gpkg.tar",
            "x//b.gpkg.tar",
            "x/b/",
            "x\\b.gpkg.tar",
            "x/b\0.gpkg.tar",
        ] {
            let mut m = manifest("{}");
            m.binpkgs[0].path = PathBuf::from(bad_bin);
            assert!(
                matches!(
                    super::plan(&m, &[]),
                    Err(FetchPlanError::InvalidPath { .. })
                ),
                "binpkg path {bad_bin:?} must be rejected"
            );
        }
    }

    #[test]
    fn binpkg_base_dir_requires_allowed_pkgdirs_entry() {
        let mut m = manifest("{}");
        let cache = PathBuf::from("/var/cache/binhost/testbin");
        m.binpkgs[0].base_dir = Some(cache.clone());
        assert!(matches!(
            super::plan(&m, &[]),
            Err(FetchPlanError::InvalidPath { .. })
        ));
        assert!(matches!(
            super::plan(&m, &[PathBuf::from("/var/cache/binhost/other")]),
            Err(FetchPlanError::InvalidPath { .. })
        ));
        let ok = super::plan(&m, std::slice::from_ref(&cache))
            .unwrap()
            .into_effects();
        assert_eq!(ok[1].root, cache);
        assert_eq!(
            ok[1].dest,
            PathBuf::from("/var/cache/binhost/testbin/x/b/b-1-1.gpkg.tar")
        );
    }
}
