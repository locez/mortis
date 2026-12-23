//! Parallel ebuild repository metadata loader (`metadata/md5-cache` with
//! seamless fallback to `/var/cache/edb/dep/<repo_location>`).

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mortis_pms::{
    Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, ParseError, RequiredUseExpr, Slot, SrcUriEntry,
    parse_dep_expr, parse_iuse, parse_keywords, parse_license, parse_required_use, parse_src_uri,
};

use crate::StoreError;
use crate::config::{PortageConfig, RepoConfig, join_under};

/// Metadata of a single ebuild loaded from `md5-cache` or `/var/cache/edb/dep`.
///
/// Header fields (`cpv`, `cpn`, `slot`, `keywords`, `iuse`, `eapi`) are parsed
/// eagerly; dependency/license/URI expressions are kept as raw strings and
/// parsed on demand via the `parse_*` methods so loading 34,000+ ebuilds stays
/// sub-200ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPkg {
    /// Category/package-version.
    pub cpv: Cpv,
    /// Category/package name.
    pub cpn: Cpn,
    /// Owning repository name.
    pub repo: String,
    /// EAPI string (default `"0"`).
    pub eapi: String,
    /// `SLOT[/SUBSLOT]` (default `"0"`).
    pub slot: Slot,
    /// Parsed `KEYWORDS`.
    pub keywords: Vec<Keyword>,
    /// Parsed explicit `IUSE` entries (with `+`/`-` defaults).
    pub iuse: Vec<IuseEntry>,
    /// Raw `DEPEND` string.
    pub depend: String,
    /// Raw `RDEPEND` string.
    pub rdepend: String,
    /// Raw `BDEPEND` string.
    pub bdepend: String,
    /// Raw `IDEPEND` string.
    pub idepend: String,
    /// Raw `PDEPEND` string.
    pub pdepend: String,
    /// Raw `SRC_URI` string.
    pub src_uri: String,
    /// Raw `LICENSE` string.
    pub license: String,
    /// Raw `REQUIRED_USE` string.
    pub required_use: String,
    /// Raw `RESTRICT` string.
    pub restrict: String,
    /// Raw `PROPERTIES` string.
    pub properties: String,
    /// `DEFINED_PHASES` tokens.
    pub defined_phases: Vec<String>,
}

impl RepoPkg {
    /// Parses `DEPEND`.
    pub fn parse_depend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.depend)
    }

    /// Parses `RDEPEND`.
    pub fn parse_rdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.rdepend)
    }

    /// Parses `BDEPEND`.
    pub fn parse_bdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.bdepend)
    }

    /// Parses `IDEPEND`.
    pub fn parse_idepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.idepend)
    }

    /// Parses `PDEPEND`.
    pub fn parse_pdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.pdepend)
    }

    /// Parses `SRC_URI`.
    pub fn parse_src_uri(&self) -> Result<DepExpr<SrcUriEntry>, ParseError> {
        parse_src_uri(&self.src_uri)
    }

    /// Parses `LICENSE`.
    pub fn parse_license(&self) -> Result<DepExpr<String>, ParseError> {
        parse_license(&self.license)
    }

    /// Parses `REQUIRED_USE`.
    pub fn parse_required_use(&self) -> Result<RequiredUseExpr, ParseError> {
        parse_required_use(&self.required_use)
    }
}

/// Indexed metadata of all ebuilds across configured repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoIndex {
    /// All loaded ebuilds in deterministic `(repo_order, category, pf)` order.
    pub packages: Vec<RepoPkg>,
    /// Fast `Cpn -> indices into packages` lookup.
    pub by_cpn: HashMap<Cpn, Vec<usize>>,
    /// Non-fatal warnings encountered while scanning caches.
    pub warnings: Vec<String>,
}

impl RepoIndex {
    /// Builds an index from an explicit package vector (useful in tests).
    pub fn from_packages(packages: Vec<RepoPkg>) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(packages.len() / 2);
        for (idx, pkg) in packages.iter().enumerate() {
            by_cpn.entry(pkg.cpn.clone()).or_default().push(idx);
        }
        Self {
            packages,
            by_cpn,
            warnings: Vec::new(),
        }
    }

    /// Iterates over all repository packages matching `cpn`.
    pub fn get(&self, cpn: &Cpn) -> impl Iterator<Item = &RepoPkg> {
        self.by_cpn
            .get(cpn)
            .into_iter()
            .flat_map(|idxs| idxs.iter().map(|&i| &self.packages[i]))
    }

    /// Looks up a specific `(cpv, optional repo)`.
    pub fn find(&self, cpv: &Cpv, repo: Option<&str>) -> Option<&RepoPkg> {
        self.get(&cpv.cpn())
            .find(|p| p.cpv == *cpv && repo.is_none_or(|r| p.repo == r))
    }

    /// Returns `<repo.location>/<cat>/<pn>/<pf>.ebuild` when `pkg.repo` is
    /// present in `config`.
    pub fn ebuild_path(&self, config: &PortageConfig, pkg: &RepoPkg) -> Option<PathBuf> {
        let repo = config.repo(&pkg.repo)?;
        Some(
            repo.location
                .join(&pkg.cpv.category)
                .join(&pkg.cpv.package)
                .join(format!("{}.ebuild", pkg.cpv.pf())),
        )
    }

    /// Number of loaded ebuilds.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether no ebuilds were loaded.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

struct CategoryWork {
    repo_order: usize,
    repo_name: String,
    category: String,
    cat_cache_dir: PathBuf,
    /// When loading from `/var/cache/edb/dep`, verify `<repo>/<cat>/<pn>/<pf>.ebuild`
    /// exists so deleted overlay ebuilds are never resurrected.
    verify_ebuild_repo: Option<PathBuf>,
}

/// Loads ebuild metadata for every repository in `config` in parallel using
/// `std::thread::scope`.
///
/// Prefers `<repo>/metadata/md5-cache`; when absent (common on overlays),
/// falls back to `<root>/var/cache/edb/dep/<repo_location_rel>` and verifies
/// that each corresponding `.ebuild` file still exists on disk.
pub fn load_repos(config: &PortageConfig) -> Result<RepoIndex, StoreError> {
    let mut work = Vec::new();
    let mut warnings = Vec::new();

    for (repo_order, repo) in config.repos.iter().enumerate() {
        let Some((cache_root, verify_repo)) = resolve_cache_root(&config.root, repo) else {
            warnings.push(format!(
                "no md5-cache or /var/cache/edb/dep cache found for repository '{}'",
                repo.name
            ));
            continue;
        };
        let entries = match fs::read_dir(&cache_root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: cache_root,
                    source,
                });
            }
        };
        let mut cats: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                (!name.starts_with('.') && e.file_type().is_ok_and(|t| t.is_dir()))
                    .then(|| (name, e.path()))
            })
            .collect();
        cats.sort_by(|a, b| a.0.cmp(&b.0));
        for (category, cat_cache_dir) in cats {
            work.push(CategoryWork {
                repo_order,
                repo_name: repo.name.clone(),
                category,
                cat_cache_dir,
                verify_ebuild_repo: verify_repo.clone(),
            });
        }
    }

    type CatChunk = (usize, String, Vec<RepoPkg>, Vec<String>);

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(work.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let mut chunks: Vec<Vec<CatChunk>> = (0..threads).map(|_| Vec::new()).collect();

    std::thread::scope(|s| {
        for slot in &mut chunks {
            let work = &work;
            let next_idx = &next_idx;
            s.spawn(move || {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = work.get(i) else {
                        break;
                    };
                    let (pkgs, warns) = scan_category(job);
                    slot.push((job.repo_order, job.category.clone(), pkgs, warns));
                }
            });
        }
    });

    let mut collected: Vec<CatChunk> = chunks.into_iter().flatten().collect();
    collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let total_pkgs: usize = collected.iter().map(|c| c.2.len()).sum();
    let mut packages = Vec::with_capacity(total_pkgs);
    for (_, _, mut pkgs, warns) in collected {
        packages.append(&mut pkgs);
        warnings.extend(warns);
    }

    let mut index = RepoIndex::from_packages(packages);
    index.warnings = warnings;
    Ok(index)
}

fn resolve_cache_root(root: &Path, repo: &RepoConfig) -> Option<(PathBuf, Option<PathBuf>)> {
    let md5_cache = repo.location.join("metadata/md5-cache");
    if md5_cache.is_dir() {
        return Some((md5_cache, None));
    }
    let dep_base = join_under(root, "var/cache/edb/dep");
    let orig_rel = repo.location.to_string_lossy();
    let orig_candidate = dep_base.join(orig_rel.trim_start_matches('/'));
    if orig_candidate.is_dir() {
        return Some((orig_candidate, Some(repo.location.clone())));
    }
    if let Ok(canon) = fs::canonicalize(&repo.location) {
        let canon_rel = canon.to_string_lossy();
        let canon_candidate = dep_base.join(canon_rel.trim_start_matches('/'));
        if canon_candidate.is_dir() {
            return Some((canon_candidate, Some(repo.location.clone())));
        }
    }
    None
}

fn scan_category(job: &CategoryWork) -> (Vec<RepoPkg>, Vec<String>) {
    let mut pkgs = Vec::new();
    let mut warnings = Vec::new();
    let Ok(entries) = fs::read_dir(&job.cat_cache_dir) else {
        return (pkgs, warnings);
    };
    let mut files: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (!name.starts_with('.') && e.file_type().is_ok_and(|t| t.is_file()))
                .then(|| (name, e.path()))
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (pf, path) in files {
        let cpv_str = format!("{}/{pf}", job.category);
        let Ok(cpv) = cpv_str.parse::<Cpv>() else {
            continue;
        };
        if let Some(repo_root) = &job.verify_ebuild_repo {
            let ebuild = repo_root
                .join(&cpv.category)
                .join(&cpv.package)
                .join(format!("{pf}.ebuild"));
            if !ebuild.is_file() {
                continue;
            }
        }
        let Ok(bytes) = fs::read(&path) else {
            warnings.push(format!("failed to read cache file {}", path.display()));
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        match parse_md5_cache_entry(&cpv, &job.repo_name, &text) {
            Ok(pkg) => pkgs.push(pkg),
            Err(reason) => warnings.push(format!("skipping {}: {reason}", path.display())),
        }
    }
    (pkgs, warnings)
}

/// Parses one `KEY=VALUE` `md5-cache` / `/var/cache/edb/dep` file into a [`RepoPkg`].
pub fn parse_md5_cache_entry(cpv: &Cpv, repo: &str, text: &str) -> Result<RepoPkg, String> {
    let mut eapi = String::new();
    let mut slot_raw = "";
    let mut keywords_raw = "";
    let mut iuse_raw = "";
    let mut depend = String::new();
    let mut rdepend = String::new();
    let mut bdepend = String::new();
    let mut idepend = String::new();
    let mut pdepend = String::new();
    let mut src_uri = String::new();
    let mut license = String::new();
    let mut required_use = String::new();
    let mut restrict = String::new();
    let mut properties = String::new();
    let mut defined_phases = Vec::new();

    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "EAPI" => eapi = v.trim().to_owned(),
            "SLOT" => slot_raw = v.trim(),
            "KEYWORDS" => keywords_raw = v,
            "IUSE" => iuse_raw = v,
            "DEPEND" => depend = v.to_owned(),
            "RDEPEND" => rdepend = v.to_owned(),
            "BDEPEND" => bdepend = v.to_owned(),
            "IDEPEND" => idepend = v.to_owned(),
            "PDEPEND" => pdepend = v.to_owned(),
            "SRC_URI" => src_uri = v.to_owned(),
            "LICENSE" => license = v.to_owned(),
            "REQUIRED_USE" => required_use = v.to_owned(),
            "RESTRICT" => restrict = v.to_owned(),
            "PROPERTIES" => properties = v.to_owned(),
            "DEFINED_PHASES" => {
                defined_phases = v
                    .split_whitespace()
                    .filter(|&p| p != "-")
                    .map(str::to_owned)
                    .collect();
            }
            _ => {}
        }
    }

    if eapi.is_empty() {
        eapi = "0".to_owned();
    }
    let slot: Slot = if slot_raw.is_empty() {
        "0".parse().expect("slot 0 is valid")
    } else {
        slot_raw.parse().map_err(|e| format!("bad SLOT: {e}"))?
    };
    let keywords = parse_keywords(keywords_raw).map_err(|e| format!("bad KEYWORDS: {e}"))?;
    let iuse = parse_iuse(iuse_raw).map_err(|e| format!("bad IUSE: {e}"))?;

    Ok(RepoPkg {
        cpn: cpv.cpn(),
        cpv: cpv.clone(),
        repo: repo.to_owned(),
        eapi,
        slot,
        keywords,
        iuse,
        depend,
        rdepend,
        bdepend,
        idepend,
        pdepend,
        src_uri,
        license,
        required_use,
        restrict,
        properties,
        defined_phases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct TempTree(PathBuf);

    impl TempTree {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "mortis-cache-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loads_md5_cache_and_edb_dep_with_ghost_filtering() {
        let tmp = TempTree::new("mixed");
        let gentoo = tmp.0.join("repos/gentoo");
        let overlay = tmp.0.join("repos/overlay");

        // ::gentoo uses metadata/md5-cache
        tmp.write(
            "repos/gentoo/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
            "EAPI=8\nSLOT=0/3\nKEYWORDS=amd64 ~arm64\nIUSE=+asm static-libs\nRDEPEND=sys-libs/zlib\nDEFINED_PHASES=compile install\n",
        );

        // ::overlay has NO metadata/md5-cache; uses <root>/var/cache/edb/dep/<repo_loc>
        let ov_dep_prefix = format!(
            "var/cache/edb/dep/{}",
            overlay.to_string_lossy().trim_start_matches('/')
        );
        tmp.write(
            &format!("{ov_dep_prefix}/app-misc/alive-1.0"),
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nRDEPEND=dev-libs/openssl:0=\n",
        );
        tmp.write("repos/overlay/app-misc/alive/alive-1.0.ebuild", "EAPI=8\n");
        // Ghost entry in /var/cache/edb/dep whose .ebuild was deleted!
        tmp.write(
            &format!("{ov_dep_prefix}/app-misc/ghost-2.0"),
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
        );

        let cfg = PortageConfig {
            root: tmp.0.clone(),
            repos: vec![
                RepoConfig {
                    name: "gentoo".into(),
                    location: gentoo,
                    priority: -1000,
                    masters: Vec::new(),
                    auto_sync: true,
                    profile_formats: Vec::new(),
                    profile_eapi_when_unspecified: None,
                },
                RepoConfig {
                    name: "overlay".into(),
                    location: overlay,
                    priority: 50,
                    masters: vec!["gentoo".into()],
                    auto_sync: true,
                    profile_formats: Vec::new(),
                    profile_eapi_when_unspecified: None,
                },
            ],
            ..Default::default()
        };

        let idx = load_repos(&cfg).unwrap();
        assert_eq!(idx.len(), 2, "ghost overlay ebuild must be filtered out");

        let ssl = idx
            .find(
                &"dev-libs/openssl-3.4.0-r1".parse().unwrap(),
                Some("gentoo"),
            )
            .unwrap();
        assert_eq!(ssl.slot.slot, "0");
        assert_eq!(ssl.slot.subslot.as_deref(), Some("3"));
        assert_eq!(ssl.iuse.len(), 2);
        assert_eq!(ssl.iuse[0].default, Some(true));
        assert!(ssl.parse_rdepend().is_ok());

        let alive = idx
            .find(&"app-misc/alive-1.0".parse().unwrap(), Some("overlay"))
            .unwrap();
        assert_eq!(alive.repo, "overlay");
        assert_eq!(
            idx.ebuild_path(&cfg, alive),
            Some(
                cfg.repo("overlay")
                    .unwrap()
                    .location
                    .join("app-misc/alive/alive-1.0.ebuild")
            )
        );
        let mut unknown = alive.clone();
        unknown.repo = "nonexistent".into();
        assert_eq!(idx.ebuild_path(&cfg, &unknown), None);
        assert!(
            idx.find(&"app-misc/ghost-2.0".parse().unwrap(), None)
                .is_none()
        );
    }
}
