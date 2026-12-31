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

/// Target selection, selectivity, and package/binpkg inclusion/exclusion filters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionPolicy {
    /// `-1` / `--oneshot`.
    #[serde(default)]
    pub oneshot: bool,
    /// `--selective[=y|n]`: avoid reinstalling already-installed targets
    /// (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selective: Option<bool>,
    /// `--noreplace`.
    #[serde(default)]
    pub noreplace: bool,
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
}

/// Upgrade traversal and rebuild trigger policy (`-u`, `-D`, `-N`, `-U`, `-e`, etc.).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePolicy {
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
    /// `--changed-slot`.
    #[serde(default)]
    pub changed_slot: bool,
    /// `-e` / `--emptytree`.
    #[serde(default)]
    pub empty_tree: bool,
    /// `--rebuild-if-new-slot[=y|n]` (`None` = Portage default `y`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_if_new_slot: Option<bool>,
    /// `--ignore-built-slot-operator-deps[=y|n]`: ignore recorded built `:=`
    /// slot/sub-slot parts of installed/binary package dependencies.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_built_slot_operator_deps: bool,
}

/// Local and remote binary package selection policy (`-k`, `-g`, `-K`, `-G`, etc.).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinpkgPolicy {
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
}

/// Dependency-graph expansion, dynamic-deps, and conflict diagnostic policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPolicy {
    /// `--complete-graph[=y|n]`: include reverse dependencies of updated
    /// packages in the calculation (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_graph: Option<bool>,
    /// `--with-bdeps=y|n` (`None` = Portage default).
    #[serde(default)]
    pub with_bdeps: Option<bool>,
    /// `--with-bdeps-auto=y|n` (`None` = Portage default `y`; when `Some(false)`
    /// and `with_bdeps` is `None`, disables automatic `bdeps="auto"` on install/
    /// upgrade while leaving `depclean` unaffected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with_bdeps_auto: Option<bool>,
    /// `--dynamic-deps=y|n`: substitute live repository cache dependencies onto
    /// installed VDB packages while preserving built `:=` sub-slot atoms
    /// (default `true`, matching Portage 3.0.83).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub dynamic_deps: bool,
    /// `--verbose-conflicts`: emit full expanded conflict and skipped-update
    /// candidate diagnostics without truncation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub verbose_conflicts: bool,
}

impl Default for GraphPolicy {
    fn default() -> Self {
        Self {
            complete_graph: None,
            with_bdeps: None,
            with_bdeps_auto: None,
            dynamic_deps: true,
            verbose_conflicts: false,
        }
    }
}

/// Input parameters to a dependency resolution run (mirrors emerge flags).
///
/// The four newly extracted sub-policies (`selection`, `upgrade`, `binpkg`,
/// `graph`) are `#[serde(flatten)]`-ed onto the wire object while `autounmask`
/// remains a nested JSON object, preserving 100% `schema_version = 1` wire
/// compatibility. Legacy top-level `"autounmask_license"` is still accepted
/// during deserialization (folding into `autounmask.allow_license` when unset)
/// and is never emitted on serialization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ResolveRequestWire")]
pub struct ResolveRequest {
    /// Atoms or sets to resolve (e.g. `@world`, `dev-libs/openssl`).
    #[serde(default)]
    pub targets: Vec<String>,
    /// Target selection, selectivity, and atom filter policy.
    #[serde(flatten)]
    pub selection: SelectionPolicy,
    /// Upgrade traversal and rebuild trigger policy.
    #[serde(flatten)]
    pub upgrade: UpgradePolicy,
    /// Local and remote binary package policy.
    #[serde(flatten)]
    pub binpkg: BinpkgPolicy,
    /// Dependency-graph expansion and conflict-reporting policy.
    #[serde(flatten)]
    pub graph: GraphPolicy,
    /// Full `--autounmask*` solver policy flags (`--autounmask`,
    /// `--autounmask-keep-masks`, `--autounmask-keep-keywords`,
    /// `--autounmask-use`, `--autounmask-license`,
    /// `--autounmask-unrestricted-atoms`, `--autounmask-backtrack`).
    #[serde(default, skip_serializing_if = "AutounmaskPolicy::is_default")]
    pub autounmask: AutounmaskPolicy,
}

#[derive(Deserialize)]
struct ResolveRequestWire {
    #[serde(default)]
    targets: Vec<String>,
    #[serde(flatten)]
    selection: SelectionPolicy,
    #[serde(flatten)]
    upgrade: UpgradePolicy,
    #[serde(flatten)]
    binpkg: BinpkgPolicy,
    #[serde(flatten)]
    graph: GraphPolicy,
    #[serde(default)]
    autounmask: AutounmaskPolicy,
    #[serde(default)]
    autounmask_license: Option<bool>,
}

impl From<ResolveRequestWire> for ResolveRequest {
    fn from(mut wire: ResolveRequestWire) -> Self {
        if wire.autounmask.allow_license.is_none() {
            wire.autounmask.allow_license = wire.autounmask_license;
        }
        Self {
            targets: wire.targets,
            selection: wire.selection,
            upgrade: wire.upgrade,
            binpkg: wire.binpkg,
            graph: wire.graph,
            autounmask: wire.autounmask,
        }
    }
}

impl ResolveRequest {
    /// Computes effective autounmask permissions for this request.
    pub fn effective_autounmask_policy(&self) -> EffectiveAutounmaskPolicy {
        self.autounmask.effective(self.binpkg.binpkg_respect_use)
    }

    /// Whether remote binhosts are enabled: `-g`/`-G`, or `FEATURES="getbinpkg"`
    /// unless explicitly disabled by `--getbinpkg=n` (Portage
    /// `_emerge/actions.py:3981-3995`).
    pub fn remote_binpkgs_enabled(&self, features_getbinpkg: bool) -> bool {
        self.binpkg.getbinpkg || (features_getbinpkg && !self.binpkg.no_getbinpkg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn w2_new_flags_round_trip_and_getbinpkg_n_blocks_features() {
        let default_json = serde_json::to_value(ResolveRequest::default()).unwrap();
        for key in [
            "no_getbinpkg",
            "deep_limit",
            "newrepo",
            "changed_deps",
            "complete_graph",
            "selective",
            "with_bdeps_auto",
            "rebuilt_binaries",
            "binpkg_changed_deps",
            "rebuilt_binaries_timestamp",
            "binpkg_respect_user_patches",
            "rebuild_if_new_slot",
            "ignore_built_slot_operator_deps",
            "dynamic_deps",
            "autounmask",
            "autounmask_license",
            "exclude",
            "usepkg_exclude",
            "usepkg_include",
            "getbinpkg_exclude",
            "getbinpkg_include",
            "buildpkg_exclude",
            "usepkg_exclude_live",
            "verbose_conflicts",
        ] {
            assert!(
                default_json.get(key).is_none(),
                "{key} must be omitted by default"
            );
        }
        let req = ResolveRequest {
            upgrade: UpgradePolicy {
                deep: true,
                deep_limit: Some(2),
                rebuild_if_new_slot: Some(false),
                ignore_built_slot_operator_deps: true,
                ..Default::default()
            },
            binpkg: BinpkgPolicy {
                no_getbinpkg: true,
                rebuilt_binaries_timestamp: Some(7),
                binpkg_respect_user_patches: Some(false),
                ..Default::default()
            },
            graph: GraphPolicy {
                with_bdeps_auto: Some(false),
                ..Default::default()
            },
            selection: SelectionPolicy {
                buildpkg_exclude: vec!["sys-kernel/*".into()],
                ..Default::default()
            },
            ..ResolveRequest::default()
        };
        let again: ResolveRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(req, again);

        assert!(!req.remote_binpkgs_enabled(true));
        assert!(ResolveRequest::default().remote_binpkgs_enabled(true));
        assert!(!ResolveRequest::default().remote_binpkgs_enabled(false));
        let g = ResolveRequest {
            binpkg: BinpkgPolicy {
                getbinpkg: true,
                ..Default::default()
            },
            ..ResolveRequest::default()
        };
        assert!(g.remote_binpkgs_enabled(false));
    }

    #[test]
    fn schema_v1_flat_json_and_legacy_autounmask_license_compat() {
        // Full pre-Wave-4 flat JSON with all 38 keys (nested `autounmask` +
        // legacy top-level `autounmask_license`).
        let legacy_full = r#"{
            "targets": ["@world", "dev-libs/foo"],
            "update": true,
            "deep": true,
            "deep_limit": 3,
            "newuse": true,
            "newrepo": true,
            "changed_use": true,
            "changed_deps": true,
            "complete_graph": true,
            "selective": false,
            "with_bdeps": true,
            "with_bdeps_auto": false,
            "noreplace": true,
            "changed_slot": true,
            "usepkg": true,
            "getbinpkg": true,
            "no_getbinpkg": false,
            "usepkgonly": false,
            "binpkg_respect_use": true,
            "rebuilt_binaries": true,
            "binpkg_changed_deps": false,
            "rebuilt_binaries_timestamp": 1700000000,
            "binpkg_respect_user_patches": false,
            "rebuild_if_new_slot": false,
            "ignore_built_slot_operator_deps": true,
            "oneshot": true,
            "empty_tree": true,
            "dynamic_deps": false,
            "autounmask_license": false,
            "autounmask": {
                "enabled": true,
                "keep_masks": true,
                "keep_keywords": false,
                "allow_use": false,
                "unrestricted_atoms": true,
                "backtrack": true
            },
            "exclude": ["dev-lang/rust"],
            "usepkg_exclude": ["app-misc/a"],
            "usepkg_include": ["app-misc/*"],
            "getbinpkg_exclude": ["dev-libs/b"],
            "getbinpkg_include": ["*/*"],
            "buildpkg_exclude": ["sys-kernel/*"],
            "usepkg_exclude_live": true,
            "verbose_conflicts": true
        }"#;
        let parsed: ResolveRequest = serde_json::from_str(legacy_full).unwrap();
        assert_eq!(parsed.targets, ["@world", "dev-libs/foo"]);
        assert!(
            parsed.upgrade.update && parsed.upgrade.deep && parsed.upgrade.deep_limit == Some(3)
        );
        assert!(parsed.upgrade.newuse && parsed.upgrade.newrepo && parsed.upgrade.changed_use);
        assert!(
            parsed.upgrade.changed_deps && parsed.upgrade.changed_slot && parsed.upgrade.empty_tree
        );
        assert_eq!(parsed.upgrade.rebuild_if_new_slot, Some(false));
        assert!(parsed.upgrade.ignore_built_slot_operator_deps);
        assert!(parsed.selection.oneshot && parsed.selection.noreplace);
        assert_eq!(parsed.selection.selective, Some(false));
        assert_eq!(parsed.selection.exclude, ["dev-lang/rust"]);
        assert_eq!(parsed.selection.usepkg_exclude, ["app-misc/a"]);
        assert_eq!(parsed.selection.usepkg_include, ["app-misc/*"]);
        assert_eq!(parsed.selection.getbinpkg_exclude, ["dev-libs/b"]);
        assert_eq!(parsed.selection.getbinpkg_include, ["*/*"]);
        assert_eq!(parsed.selection.buildpkg_exclude, ["sys-kernel/*"]);
        assert_eq!(parsed.selection.usepkg_exclude_live, Some(true));
        assert!(parsed.binpkg.usepkg && parsed.binpkg.getbinpkg && !parsed.binpkg.no_getbinpkg);
        assert!(!parsed.binpkg.usepkgonly);
        assert_eq!(parsed.binpkg.binpkg_respect_use, Some(true));
        assert_eq!(parsed.binpkg.rebuilt_binaries, Some(true));
        assert_eq!(parsed.binpkg.binpkg_changed_deps, Some(false));
        assert_eq!(
            parsed.binpkg.rebuilt_binaries_timestamp,
            Some(1_700_000_000)
        );
        assert_eq!(parsed.binpkg.binpkg_respect_user_patches, Some(false));
        assert_eq!(parsed.graph.complete_graph, Some(true));
        assert_eq!(parsed.graph.with_bdeps, Some(true));
        assert_eq!(parsed.graph.with_bdeps_auto, Some(false));
        assert!(!parsed.graph.dynamic_deps && parsed.graph.verbose_conflicts);
        // Legacy top-level `autounmask_license: false` folded cleanly into `autounmask.allow_license`.
        assert_eq!(parsed.autounmask.allow_license, Some(false));
        assert_eq!(parsed.autounmask.keep_masks, Some(true));
        assert_eq!(parsed.autounmask.unrestricted_atoms, Some(true));

        // Re-serialization keeps flat top-level keys, keeps `autounmask` nested,
        // and NEVER emits retired `autounmask_license`.
        let val = serde_json::to_value(&parsed).unwrap();
        assert!(val.get("autounmask_license").is_none());
        assert_eq!(val["autounmask"]["allow_license"], false);
        assert_eq!(val["deep_limit"], 3);
        assert_eq!(val["dynamic_deps"], false);
        assert_eq!(val["exclude"], serde_json::json!(["dev-lang/rust"]));
        assert!(val.get("selection").is_none());
        assert!(val.get("upgrade").is_none());
        assert!(val.get("binpkg").is_none());
        assert!(val.get("graph").is_none());

        // Precedence: explicit `autounmask.allow_license` wins over legacy `autounmask_license`.
        let both: ResolveRequest = serde_json::from_str(
            r#"{"targets":["@world"],"autounmask_license":false,"autounmask":{"allow_license":true}}"#,
        )
        .unwrap();
        assert_eq!(both.autounmask.allow_license, Some(true));
        assert!(both.effective_autounmask_policy().allow_license);

        let both_rev: ResolveRequest = serde_json::from_str(
            r#"{"targets":["@world"],"autounmask_license":true,"autounmask":{"allow_license":false}}"#,
        )
        .unwrap();
        assert_eq!(both_rev.autounmask.allow_license, Some(false));
        assert!(!both_rev.effective_autounmask_policy().allow_license);
    }
}
