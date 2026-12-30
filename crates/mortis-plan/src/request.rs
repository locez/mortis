//! `ResolveRequest`: Phase 2 input wire contract for `mortis resolve`
//! (mirrors `emerge` dependency-resolution flags).

use serde::{Deserialize, Serialize};

use crate::{AutounmaskPolicy, EffectiveAutounmaskPolicy};

const fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Input parameters to a dependency resolution run (mirrors emerge flags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveRequest {
    /// Atoms or sets to resolve (e.g. `@world`, `dev-libs/openssl`).
    #[serde(default)]
    pub targets: Vec<String>,
    /// `-u` / `--update`.
    #[serde(default)]
    pub update: bool,
    /// `-D` / `--deep`.
    #[serde(default)]
    pub deep: bool,
    /// Finite `--deep=<N>` traversal depth (only meaningful with `deep`;
    /// `None` = unlimited `--deep`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_limit: Option<usize>,
    /// `-N` / `--newuse`.
    #[serde(default)]
    pub newuse: bool,
    /// `--newrepo`: rebuild when the preferred repository changes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub newrepo: bool,
    /// `-U` / `--changed-use`.
    #[serde(default)]
    pub changed_use: bool,
    /// `--changed-deps`: rebuild installed packages whose effective dependencies
    /// differ from the live repository ebuild.
    #[serde(default, skip_serializing_if = "is_false")]
    pub changed_deps: bool,
    /// `--complete-graph[=y|n]`: include reverse dependencies of updated
    /// packages in the calculation (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_graph: Option<bool>,
    /// `--selective[=y|n]`: avoid reinstalling already-installed targets
    /// (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selective: Option<bool>,
    /// `--with-bdeps=y|n` (`None` = Portage default).
    #[serde(default)]
    pub with_bdeps: Option<bool>,
    /// `--with-bdeps-auto=y|n` (`None` = Portage default `y`; when `Some(false)`
    /// and `with_bdeps` is `None`, disables automatic `bdeps="auto"` on install/
    /// upgrade while leaving `depclean` unaffected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with_bdeps_auto: Option<bool>,
    /// `--noreplace`.
    #[serde(default)]
    pub noreplace: bool,
    /// `--changed-slot`.
    #[serde(default)]
    pub changed_slot: bool,
    /// `-k` / `--usepkg`.
    #[serde(default)]
    pub usepkg: bool,
    /// `-g` / `--getbinpkg`.
    #[serde(default)]
    pub getbinpkg: bool,
    /// Explicit `--getbinpkg=n` (CLI or `EMERGE_DEFAULT_OPTS`): blocks
    /// `FEATURES="getbinpkg"` from enabling remote binhosts (Portage
    /// `_emerge/actions.py:3981-3995`). A bare `--usepkg=n` never sets this.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_getbinpkg: bool,
    /// `-G` / `--usepkgonly`.
    #[serde(default)]
    pub usepkgonly: bool,
    /// `--binpkg-respect-use=y|n` (`None` = Portage default).
    #[serde(default)]
    pub binpkg_respect_use: Option<bool>,
    /// `--rebuilt-binaries[=y|n]` (`None` = Portage default: enabled for `-uDK`/`-uDG`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt_binaries: Option<bool>,
    /// `--binpkg-changed-deps[=y|n]` (`None` = Portage default: enabled unless `--usepkgonly`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binpkg_changed_deps: Option<bool>,
    /// `--rebuilt-binaries-timestamp=<secs>`: only binpkgs with
    /// `BUILD_TIME > installed` and `>= secs` count as rebuilt binaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt_binaries_timestamp: Option<u64>,
    /// `--binpkg-respect-user-patches[=y|n]` (`None` = Portage default `y`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binpkg_respect_user_patches: Option<bool>,
    /// `--rebuild-if-new-slot[=y|n]` (`None` = Portage default `y`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_if_new_slot: Option<bool>,
    /// `--ignore-built-slot-operator-deps[=y|n]`: ignore recorded built `:=`
    /// slot/sub-slot parts of installed/binary package dependencies.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_built_slot_operator_deps: bool,
    /// `-1` / `--oneshot`.
    #[serde(default)]
    pub oneshot: bool,
    /// `-e` / `--emptytree`.
    #[serde(default)]
    pub empty_tree: bool,
    /// `--dynamic-deps=y|n`: substitute live repository cache dependencies onto
    /// installed VDB packages while preserving built `:=` sub-slot atoms
    /// (default `true`, matching Portage 3.0.83).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub dynamic_deps: bool,
    /// `--autounmask-license[=y|n]`: `None` or `Some(true)` allows license
    /// changes in [`crate::ConflictReport::config_changes`]; `Some(false)` withholds
    /// them and sets [`crate::ConflictReport::withheld_license_conflict`] when a
    /// required candidate needs a license change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autounmask_license: Option<bool>,
    /// Full `--autounmask*` solver policy flags (`--autounmask`,
    /// `--autounmask-keep-masks`, `--autounmask-keep-keywords`,
    /// `--autounmask-use`, `--autounmask-license`,
    /// `--autounmask-unrestricted-atoms`, `--autounmask-backtrack`).
    #[serde(default, skip_serializing_if = "AutounmaskPolicy::is_default")]
    pub autounmask: AutounmaskPolicy,
    /// `--exclude <ATOM>` package atoms excluded from being merged/rebuilt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// `--usepkg-exclude <ATOM>` package atoms for which binary packages are ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_exclude: Vec<String>,
    /// `--usepkg-include <ATOM>` package atoms for which binary packages are allowed
    /// (when non-empty, non-matching binary packages are ignored).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_include: Vec<String>,
    /// `--getbinpkg-exclude <ATOM>` package atoms for which remote binary packages
    /// are ignored (local `$PKGDIR` binary packages remain eligible).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_exclude: Vec<String>,
    /// `--getbinpkg-include <ATOM>` package atoms for which remote binary packages
    /// are allowed (when non-empty, non-matching remote binary packages are ignored;
    /// local `$PKGDIR` binary packages remain eligible).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_include: Vec<String>,
    /// `--buildpkg-exclude <ATOM>` package atoms for which no binary packages
    /// should be built (also suppresses proactive `FEATURES="buildpkg-proactive"`
    /// rebuilds in SAT).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buildpkg_exclude: Vec<String>,
    /// `--usepkg-exclude-live[=y|n]`: exclude binary packages with `PROPERTIES=live`
    /// (`None` = Portage default: disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usepkg_exclude_live: Option<bool>,
    /// `--verbose-conflicts`: emit full expanded conflict and skipped-update
    /// candidate diagnostics without truncation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub verbose_conflicts: bool,
}

impl Default for ResolveRequest {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            update: false,
            deep: false,
            deep_limit: None,
            newuse: false,
            newrepo: false,
            changed_use: false,
            changed_deps: false,
            complete_graph: None,
            selective: None,
            with_bdeps: None,
            with_bdeps_auto: None,
            noreplace: false,
            changed_slot: false,
            usepkg: false,
            getbinpkg: false,
            no_getbinpkg: false,
            usepkgonly: false,
            binpkg_respect_use: None,
            rebuilt_binaries: None,
            binpkg_changed_deps: None,
            rebuilt_binaries_timestamp: None,
            binpkg_respect_user_patches: None,
            rebuild_if_new_slot: None,
            ignore_built_slot_operator_deps: false,
            oneshot: false,
            empty_tree: false,
            dynamic_deps: true,
            autounmask_license: None,
            autounmask: AutounmaskPolicy::default(),
            exclude: Vec::new(),
            usepkg_exclude: Vec::new(),
            usepkg_include: Vec::new(),
            getbinpkg_exclude: Vec::new(),
            getbinpkg_include: Vec::new(),
            buildpkg_exclude: Vec::new(),
            usepkg_exclude_live: None,
            verbose_conflicts: false,
        }
    }
}

impl ResolveRequest {
    /// Computes effective autounmask permissions for this request.
    pub fn effective_autounmask_policy(&self) -> EffectiveAutounmaskPolicy {
        self.autounmask
            .effective(self.autounmask_license, self.binpkg_respect_use)
    }

    /// Whether remote binhosts are enabled: `-g`/`-G`, or `FEATURES="getbinpkg"`
    /// unless explicitly disabled by `--getbinpkg=n` (Portage
    /// `_emerge/actions.py:3981-3995`).
    pub fn remote_binpkgs_enabled(&self, features_getbinpkg: bool) -> bool {
        self.getbinpkg || (features_getbinpkg && !self.no_getbinpkg)
    }
}

#[cfg(test)]
mod tests {
    use super::ResolveRequest;

    #[test]
    fn w2_new_flags_round_trip_and_getbinpkg_n_blocks_features() {
        let default_json = serde_json::to_value(ResolveRequest::default()).unwrap();
        for key in [
            "no_getbinpkg",
            "deep_limit",
            "with_bdeps_auto",
            "rebuilt_binaries_timestamp",
            "binpkg_respect_user_patches",
            "rebuild_if_new_slot",
            "ignore_built_slot_operator_deps",
            "buildpkg_exclude",
        ] {
            assert!(
                default_json.get(key).is_none(),
                "{key} must be omitted by default"
            );
        }
        let req = ResolveRequest {
            deep: true,
            deep_limit: Some(2),
            no_getbinpkg: true,
            with_bdeps_auto: Some(false),
            rebuilt_binaries_timestamp: Some(7),
            binpkg_respect_user_patches: Some(false),
            rebuild_if_new_slot: Some(false),
            ignore_built_slot_operator_deps: true,
            buildpkg_exclude: vec!["sys-kernel/*".into()],
            ..ResolveRequest::default()
        };
        let again: ResolveRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(req, again);

        assert!(!req.remote_binpkgs_enabled(true));
        assert!(ResolveRequest::default().remote_binpkgs_enabled(true));
        assert!(!ResolveRequest::default().remote_binpkgs_enabled(false));
        let g = ResolveRequest {
            getbinpkg: true,
            ..ResolveRequest::default()
        };
        assert!(g.remote_binpkgs_enabled(false));
    }
}
