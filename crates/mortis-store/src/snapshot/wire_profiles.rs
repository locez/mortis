//! Wire DTOs for [`ProfileNode`] and [`RepoProfileRules`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::{ProfileNode, RepoProfileRules};

use super::{is_false, path_to_str};

/// Wire DTO for [`ProfileNode`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileNodeDto {
    /// Normalized profile directory path.
    pub path: String,
    /// Effective profile EAPI.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eapi: String,
    /// Owning repository name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Effective `profile-formats`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_formats: Vec<String>,
    /// Whether `::repo` qualifiers are permitted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_repo_deps: bool,
    /// Whether build-ID atoms are permitted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_build_id: bool,
    /// Whether this node was loaded from `/etc/portage/profile` (even with an explicit `eapi`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_user_profile: bool,
    /// Whether this node is `/etc/portage/profile` without explicit `eapi` (`USE_EXPAND:` syntax).
    #[serde(default, skip_serializing_if = "is_false")]
    pub user_config: bool,
    /// Filtered `make.defaults` variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub make_defaults: BTreeMap<String, String>,
    /// `packages` lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// `package.provided` lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_provided: Vec<String>,
    /// `package.mask` lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_mask: Vec<String>,
    /// `package.unmask` lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_unmask: Vec<String>,
    /// `package.use` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use: Vec<(String, Vec<String>)>,
    /// `use.stable` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable: Vec<String>,
    /// `package.use.stable` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable: Vec<(String, Vec<String>)>,
    /// `package.use.mask` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `package.use.force` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `package.use.stable.mask` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `package.use.stable.force` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
    /// `package.keywords` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_keywords: Vec<(String, Vec<String>)>,
    /// `package.accept_keywords` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_accept_keywords: Vec<(String, Vec<String>)>,
    /// `package.license` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_license: Vec<(String, Vec<String>)>,
    /// `use.mask` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_mask: Vec<String>,
    /// `use.force` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_force: Vec<String>,
    /// `use.stable.mask` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable_mask: Vec<String>,
    /// `use.stable.force` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable_force: Vec<String>,
}

/// Wire DTO for [`RepoProfileRules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoProfileRulesDto {
    /// Repository name.
    pub repo: String,
    /// Effective EAPI.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eapi: String,
    /// Whether `::repo` qualifiers are permitted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_repo_deps: bool,
    /// Whether build-ID atoms are permitted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_build_id: bool,
    /// Filtered `make.defaults`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub make_defaults: BTreeMap<String, String>,
    /// `package.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_mask: Vec<String>,
    /// `package.unmask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_unmask: Vec<String>,
    /// `use.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_mask: Vec<String>,
    /// `use.force`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_force: Vec<String>,
    /// `use.stable.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable_mask: Vec<String>,
    /// `use.stable.force`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable_force: Vec<String>,
    /// `package.use`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use: Vec<(String, Vec<String>)>,
    /// `use.stable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_stable: Vec<String>,
    /// `package.use.stable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable: Vec<(String, Vec<String>)>,
    /// `package.use.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `package.use.force`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `package.use.stable.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `package.use.stable.force`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
}

impl ProfileNodeDto {
    pub(super) fn from_node(n: &ProfileNode) -> Self {
        Self {
            path: path_to_str(&n.path),
            eapi: n.eapi.clone(),
            repo: n.repo.clone(),
            profile_formats: n.profile_formats.clone(),
            allow_repo_deps: n.allow_repo_deps,
            allow_build_id: n.allow_build_id,
            is_user_profile: n.is_user_profile,
            user_config: n.user_config,
            make_defaults: n.make_defaults.clone(),
            packages: n.packages.clone(),
            package_provided: n.package_provided.clone(),
            package_mask: n.package_mask.clone(),
            package_unmask: n.package_unmask.clone(),
            package_use: n.package_use.clone(),
            use_stable: n.use_stable.clone(),
            package_use_stable: n.package_use_stable.clone(),
            package_use_mask: n.package_use_mask.clone(),
            package_use_force: n.package_use_force.clone(),
            package_use_stable_mask: n.package_use_stable_mask.clone(),
            package_use_stable_force: n.package_use_stable_force.clone(),
            package_keywords: n.package_keywords.clone(),
            package_accept_keywords: n.package_accept_keywords.clone(),
            package_license: n.package_license.clone(),
            use_mask: n.use_mask.clone(),
            use_force: n.use_force.clone(),
            use_stable_mask: n.use_stable_mask.clone(),
            use_stable_force: n.use_stable_force.clone(),
        }
    }

    pub(super) fn into_node(self) -> ProfileNode {
        ProfileNode {
            path: PathBuf::from(self.path),
            eapi: self.eapi,
            repo: self.repo,
            profile_formats: self.profile_formats,
            allow_repo_deps: self.allow_repo_deps,
            allow_build_id: self.allow_build_id,
            is_user_profile: self.is_user_profile,
            user_config: self.user_config,
            make_defaults: self.make_defaults,
            packages: self.packages,
            package_provided: self.package_provided,
            package_mask: self.package_mask,
            package_unmask: self.package_unmask,
            package_use: self.package_use,
            use_stable: self.use_stable,
            package_use_stable: self.package_use_stable,
            package_use_mask: self.package_use_mask,
            package_use_force: self.package_use_force,
            package_use_stable_mask: self.package_use_stable_mask,
            package_use_stable_force: self.package_use_stable_force,
            package_keywords: self.package_keywords,
            package_accept_keywords: self.package_accept_keywords,
            package_license: self.package_license,
            use_mask: self.use_mask,
            use_force: self.use_force,
            use_stable_mask: self.use_stable_mask,
            use_stable_force: self.use_stable_force,
        }
    }
}

impl RepoProfileRulesDto {
    pub(super) fn from_rules(r: &RepoProfileRules) -> Self {
        Self {
            repo: r.repo.clone(),
            eapi: r.eapi.clone(),
            allow_repo_deps: r.allow_repo_deps,
            allow_build_id: r.allow_build_id,
            make_defaults: r.make_defaults.clone(),
            package_mask: r.package_mask.clone(),
            package_unmask: r.package_unmask.clone(),
            use_mask: r.use_mask.clone(),
            use_force: r.use_force.clone(),
            use_stable_mask: r.use_stable_mask.clone(),
            use_stable_force: r.use_stable_force.clone(),
            package_use: r.package_use.clone(),
            use_stable: r.use_stable.clone(),
            package_use_stable: r.package_use_stable.clone(),
            package_use_mask: r.package_use_mask.clone(),
            package_use_force: r.package_use_force.clone(),
            package_use_stable_mask: r.package_use_stable_mask.clone(),
            package_use_stable_force: r.package_use_stable_force.clone(),
        }
    }

    pub(super) fn into_rules(self) -> RepoProfileRules {
        RepoProfileRules {
            repo: self.repo,
            eapi: self.eapi,
            allow_repo_deps: self.allow_repo_deps,
            allow_build_id: self.allow_build_id,
            make_defaults: self.make_defaults,
            package_mask: self.package_mask,
            package_unmask: self.package_unmask,
            use_mask: self.use_mask,
            use_force: self.use_force,
            use_stable_mask: self.use_stable_mask,
            use_stable_force: self.use_stable_force,
            package_use: self.package_use,
            use_stable: self.use_stable,
            package_use_stable: self.package_use_stable,
            package_use_mask: self.package_use_mask,
            package_use_force: self.package_use_force,
            package_use_stable_mask: self.package_use_stable_mask,
            package_use_stable_force: self.package_use_stable_force,
        }
    }
}
