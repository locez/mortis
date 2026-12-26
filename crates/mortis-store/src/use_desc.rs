//! Pure-Rust reader for Portage USE flag descriptions across repositories and
//! `/etc/portage/profile`:
//! - `profiles/use.desc` (global flags: `flag - description`)
//! - `profiles/use.local.desc` (package-local flags: `cat/pkg:flag - description`)
//! - `profiles/desc/*.desc` (`USE_EXPAND` flags: `<prefix>.desc` -> `<prefix>_<val>`)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use mortis_pms::Cpn;

use crate::config::{PortageConfig, RepoConfig, join_under};

/// Merged index of global, `USE_EXPAND`, and package-local USE flag descriptions
/// loaded from active repositories (lowest priority first so higher-priority
/// overlays override lower ones) and `<config_root>/etc/portage/profile`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UseDescIndex {
    /// Global `profiles/use.desc` descriptions (`flag -> description`).
    global: BTreeMap<String, String>,
    /// `profiles/desc/<prefix>.desc` descriptions (`<prefix>_<val> -> (VAR_NAME, description)`).
    expand: BTreeMap<String, (String, String)>,
    /// Package-local `profiles/use.local.desc` descriptions (`cpn -> (flag -> description)`).
    local: BTreeMap<Cpn, BTreeMap<String, String>>,
}

/// Complete lookup result for a single USE flag across global, `USE_EXPAND`,
/// and package-local description tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UseFlagLookup {
    /// Queried flag name.
    pub flag: String,
    /// Global description from `profiles/use.desc`, if present.
    pub global: Option<String>,
    /// `USE_EXPAND` description from `profiles/desc/*.desc` as
    /// `(VAR_NAME, description)` (e.g. `("VIDEO_CARDS", "...")`), if present.
    pub expand: Option<(String, String)>,
    /// All package-local descriptions from `profiles/use.local.desc` for this
    /// flag, sorted by [`Cpn`].
    pub local: Vec<(Cpn, String)>,
}

impl UseDescIndex {
    /// Loads USE flag descriptions from every repository in `config.repos`
    /// (ordered lowest-priority first, with `config.main_repo` loaded before
    /// equal-priority overlays) and then from `<config_root>/etc/portage/profile`
    /// if present.
    ///
    /// Missing files/directories, blank lines, `#` comments, and malformed lines
    /// are silently skipped.
    pub fn load(config: &PortageConfig) -> Self {
        let mut index = Self::default();

        let mut repos: Vec<&RepoConfig> = config.repos.iter().collect();
        repos.sort_by_key(|r| (r.priority, r.name != config.main_repo));

        for repo in repos {
            index.load_profile_dir(&repo.location.join("profiles"));
        }

        if !config.config_root.as_os_str().is_empty() {
            let user_profile = join_under(&config.config_root, "etc/portage/profile");
            index.load_profile_dir(&user_profile);
        }

        index
    }

    /// Returns the best description for `flag`, checking package-local
    /// `use.local.desc` for `cpn` first (when provided), then `profiles/desc/*.desc`
    /// (`USE_EXPAND`), and finally global `use.desc`.
    pub fn describe(&self, cpn: Option<&Cpn>, flag: &str) -> Option<&str> {
        if let Some(pkg) = cpn
            && let Some(desc) = self.describe_local(pkg, flag)
        {
            return Some(desc);
        }
        if let Some((_, desc)) = self.expand.get(flag) {
            return Some(desc.as_str());
        }
        self.describe_global(flag)
    }

    /// Returns the package-local description of `flag` for `cpn` from
    /// `use.local.desc`, if present.
    pub fn describe_local(&self, cpn: &Cpn, flag: &str) -> Option<&str> {
        self.local
            .get(cpn)
            .and_then(|flags| flags.get(flag))
            .map(String::as_str)
    }

    /// Returns the global description of `flag` from `use.desc`, if present.
    pub fn describe_global(&self, flag: &str) -> Option<&str> {
        self.global.get(flag).map(String::as_str)
    }

    /// Looks up all global, `USE_EXPAND`, and package-local descriptions for
    /// `flag`. Local entries are returned sorted by [`Cpn`].
    pub fn lookup(&self, flag: &str) -> UseFlagLookup {
        let local = self
            .local
            .iter()
            .filter_map(|(cpn, flags)| flags.get(flag).map(|desc| (cpn.clone(), desc.clone())))
            .collect();

        UseFlagLookup {
            flag: flag.to_owned(),
            global: self.global.get(flag).cloned(),
            expand: self.expand.get(flag).cloned(),
            local,
        }
    }

    /// Searches global (`use.desc`) and `USE_EXPAND` (`profiles/desc/*.desc`)
    /// flag names and descriptions case-insensitively for `query`.
    ///
    /// Returns `(flag, description)` pairs ordered with flag-name matches first,
    /// then alphabetically by flag name.
    pub fn search_descriptions(&self, query: &str) -> Vec<(String, String)> {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }

        // Deduplicate by flag name, preferring `expand` over `global` to match
        // `describe()` precedence when a flag appears in both.
        let mut hits: BTreeMap<&str, (&str, bool)> = BTreeMap::new();

        for (flag, desc) in &self.global {
            let name_match = flag.to_ascii_lowercase().contains(&needle);
            if name_match || desc.to_ascii_lowercase().contains(&needle) {
                hits.insert(flag.as_str(), (desc.as_str(), name_match));
            }
        }

        for (flag, (var_name, desc)) in &self.expand {
            let name_match = flag.to_ascii_lowercase().contains(&needle)
                || var_name.to_ascii_lowercase().contains(&needle);
            if name_match || desc.to_ascii_lowercase().contains(&needle) {
                hits.insert(flag.as_str(), (desc.as_str(), name_match));
            }
        }

        let mut out: Vec<(String, String, bool)> = hits
            .into_iter()
            .map(|(flag, (desc, name_match))| (flag.to_owned(), desc.to_owned(), name_match))
            .collect();
        out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        out.into_iter()
            .map(|(flag, desc, _)| (flag, desc))
            .collect()
    }

    fn load_profile_dir(&mut self, profile_dir: &Path) {
        if !profile_dir.is_dir() {
            return;
        }
        self.load_use_desc(&profile_dir.join("use.desc"));
        self.load_use_local_desc(&profile_dir.join("use.local.desc"));
        self.load_expand_dir(&profile_dir.join("desc"));
    }

    fn load_use_desc(&mut self, path: &Path) {
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (key, desc) in parse_desc_lines(&text) {
            self.global.insert(key.to_owned(), desc.to_owned());
        }
    }

    fn load_use_local_desc(&mut self, path: &Path) {
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (key, desc) in parse_desc_lines(&text) {
            let Some((cpn_raw, flag_raw)) = key.split_once(':') else {
                continue;
            };
            let flag = flag_raw.trim();
            if flag.is_empty() {
                continue;
            }
            let Ok(cpn) = cpn_raw.trim().parse::<Cpn>() else {
                continue;
            };
            self.local
                .entry(cpn)
                .or_default()
                .insert(flag.to_owned(), desc.to_owned());
        }
    }

    fn load_expand_dir(&mut self, desc_dir: &Path) {
        let Ok(rd) = fs::read_dir(desc_dir) else {
            return;
        };
        let mut files: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|ent| {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    return None;
                }
                let prefix = name.strip_suffix(".desc")?;
                if prefix.is_empty() {
                    return None;
                }
                let path = ent.path();
                path.is_file().then(|| (prefix.to_ascii_lowercase(), path))
            })
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (prefix, path) in files {
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let var_name = prefix.to_ascii_uppercase();
            for (val, desc) in parse_desc_lines(&text) {
                let full_flag = format!("{prefix}_{val}");
                self.expand
                    .insert(full_flag, (var_name.clone(), desc.to_owned()));
            }
        }
    }
}

/// Parses non-comment, non-blank `key - description` lines, splitting on the
/// first `" - "`.
fn parse_desc_lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|raw| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let (lhs, rhs) = line.split_once(" - ")?;
        let key = lhs.trim();
        let desc = rhs.trim();
        (!key.is_empty() && !desc.is_empty()).then_some((key, desc))
    })
}
