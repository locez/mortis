//! `mortis use <flag>` USE flag description & system-status lookup (replaces
//! `equery u` / `quse`). Reads `profiles/use.desc`, `profiles/use.local.desc`,
//! and `profiles/desc/*.desc` via [`UseDescIndex`] without scanning ebuilds.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::time::Instant;

use mortis_solver::SolverConfig;
use mortis_store::config::{DEFAULT_USE_ORDER, INCREMENTALS, PortageConfig};
use mortis_store::use_desc::UseDescIndex;
use mortis_store::use_eval::expand_colon_syntax;
use serde_json::{Value, json};

use crate::args::{UseArgs, Verbosity};
use crate::default_opts;
use crate::output::Style;
use crate::wiring::load_portage_config;

/// Maximum per-package local descriptions shown in normal mode before
/// truncating with `... and N more (use -v to show all)`.
const NORMAL_LOCAL_CAP: usize = 20;

/// Maximum related-flag suggestions shown when a USE flag has no description.
const MAX_SUGGESTIONS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalUseState {
    Enabled,
    Disabled,
    Forced,
    Masked,
    NotSet,
}

impl GlobalUseState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Forced => "forced",
            Self::Masked => "masked",
            Self::NotSet => "not_set",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GlobalUseStatus {
    state: GlobalUseState,
    source: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UseReport {
    flag: String,
    found: bool,
    global: Option<String>,
    expand: Option<(String, String)>,
    local: Vec<(String, String)>,
    global_status: GlobalUseStatus,
    suggestions: Vec<(String, String)>,
    elapsed_ms: u64,
}

/// Runs `mortis use [OPTIONS] <flag>` (`< 20 ms`, no ebuild scan).
pub(crate) fn run_use(mut args: UseArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let flag = normalize_flag_name(&args.flag)?;
    let index = UseDescIndex::load(&config);
    let lookup = index.lookup(flag);
    let found = lookup.global.is_some() || lookup.expand.is_some() || !lookup.local.is_empty();

    let suggestions = if found {
        Vec::new()
    } else {
        index
            .search_descriptions(flag)
            .into_iter()
            .take(MAX_SUGGESTIONS)
            .collect()
    };

    let expand_var = lookup.expand.as_ref().map(|(var, _)| var.as_str());
    let global_status = eval_global_use_status(&config, flag, expand_var);

    let report = UseReport {
        flag: lookup.flag,
        found,
        global: lookup.global,
        expand: lookup.expand,
        local: lookup
            .local
            .into_iter()
            .map(|(cpn, desc)| (cpn.to_string(), desc))
            .collect(),
        global_status,
        suggestions,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    let exit_code = u8::from(!report.found);

    if args.json {
        let doc = use_report_json(&report);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(exit_code);
    }

    let style = Style::for_stdout(args.color);
    let rendered = format_use_report(&report, args.verbosity, style);
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(exit_code)
}

fn normalize_flag_name(raw: &str) -> Result<&str, String> {
    let flag = raw.trim().trim_start_matches(['+', '-']);
    if flag.is_empty() {
        return Err(format!("invalid USE flag name '{raw}'"));
    }
    Ok(flag)
}

/// Evaluates whether `flag` is globally enabled, disabled, forced, masked, or
/// unset across active Portage profile defaults, `make.conf`, `env`, and
/// profile `use.force` / `use.mask` (mirroring PMS `USE_ORDER`).
fn eval_global_use_status(
    config: &PortageConfig,
    flag: &str,
    expand_var: Option<&str>,
) -> GlobalUseStatus {
    let split_var = |k: &str| -> Vec<String> {
        config
            .var(k)
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    };

    let mut use_expand = split_var("USE_EXPAND");
    if let Some(var) = expand_var
        && !use_expand.iter().any(|v| v == var)
    {
        use_expand.push(var.to_owned());
    }
    let use_expand_unprefixed = split_var("USE_EXPAND_UNPREFIXED");

    let use_order: Vec<&str> = config
        .var("USE_ORDER")
        .unwrap_or(DEFAULT_USE_ORDER)
        .split(':')
        .filter(|s| !s.is_empty())
        .collect();

    // Per Portage `UseManager.extract_global_USE_changes` (`config.py:831-835`):
    // exact `*/*` entries in `/etc/portage/package.use` belong to the global
    // `"conf"` layer (after `make.conf` `USE` and before `make.conf` `USE_EXPAND`).
    let conf_global_pkg_use: Vec<&[String]> = config
        .user_package_use
        .iter()
        .filter(|(raw, _)| raw.trim() == "*/*")
        .map(|(_, vals)| vals.as_slice())
        .collect();

    let mut state: Option<(bool, &'static str)> = None;

    for &layer in use_order.iter().rev() {
        match layer {
            "features" => {
                if flag == "test" && config.features.contains("test") {
                    state = Some((true, "FEATURES"));
                }
            }
            "defaults" => {
                for node in &config.profiles {
                    apply_profile_defaults_node(
                        &mut state,
                        &node.make_defaults,
                        flag,
                        &use_expand,
                        &use_expand_unprefixed,
                    );
                }
            }
            "conf" => {
                apply_var_layer(
                    &mut state,
                    &config.make_conf,
                    "make.conf",
                    &conf_global_pkg_use,
                    flag,
                    &use_expand,
                    &use_expand_unprefixed,
                );
            }
            "env" => {
                apply_var_layer(
                    &mut state,
                    &config.env_overrides,
                    "environment",
                    &[],
                    flag,
                    &use_expand,
                    &use_expand_unprefixed,
                );
            }
            _ => {}
        }
    }

    // Per Portage `UseManager.getUseMask(pkg=None)` / `getUseForce(pkg=None)`
    // (`UseManager.py:446,504`): global masks/forces come strictly from active
    // profiles (never unrelated overlay/repo `profiles/use.{mask,force}`).
    let mut forced = BTreeSet::new();
    let mut masked = BTreeSet::new();
    for node in &config.profiles {
        apply_simple_modifier(&mut forced, &node.use_force);
        apply_simple_modifier(&mut masked, &node.use_mask);
    }
    if let Some(arch) = config
        .profiles
        .iter()
        .rev()
        .find_map(|p| p.make_defaults.get("ARCH"))
        .or_else(|| config.vars.get("ARCH"))
        .filter(|s| !s.is_empty())
    {
        forced.insert(arch.clone());
    }

    if masked.contains(flag) {
        return GlobalUseStatus {
            state: GlobalUseState::Masked,
            source: Some("profile use.mask"),
        };
    }
    if forced.contains(flag) {
        return GlobalUseStatus {
            state: GlobalUseState::Forced,
            source: Some("profile use.force"),
        };
    }

    match state {
        Some((true, src)) => GlobalUseStatus {
            state: GlobalUseState::Enabled,
            source: Some(src),
        },
        Some((false, src)) => GlobalUseStatus {
            state: GlobalUseState::Disabled,
            source: Some(src),
        },
        None => GlobalUseStatus {
            state: GlobalUseState::NotSet,
            source: None,
        },
    }
}

fn apply_simple_modifier(set: &mut BTreeSet<String>, tokens: &[String]) {
    for tok in tokens {
        if tok == "-*" {
            set.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            set.remove(neg);
        } else {
            set.insert(tok.trim_start_matches('+').to_owned());
        }
    }
}

/// Matches Portage `portage/package/ebuild/config.py:2909, 2918`: USE wildcard
/// expansion applies ONLY to `_*`-suffixed tokens (`foo_*` -> prefix `"foo_"`),
/// never arbitrary `foo*` or bare `*`.
fn wildcard_underscore_prefix(tok: &str) -> Option<&str> {
    tok.ends_with("_*").then(|| &tok[..tok.len() - 1])
}

fn apply_use_token(
    state: &mut Option<(bool, &'static str)>,
    raw: &str,
    source: &'static str,
    flag: &str,
) {
    let tok = raw.trim_start_matches('+');
    if tok.is_empty() {
        return;
    }
    if tok == "-*" {
        if state.is_some_and(|(on, _)| on) {
            *state = Some((false, source));
        }
    } else if let Some(neg) = tok.strip_prefix('-') {
        if let Some(pfx) = wildcard_underscore_prefix(neg) {
            if flag.starts_with(pfx) && state.is_some_and(|(on, _)| on) {
                *state = Some((false, source));
            }
        } else if neg == flag {
            *state = Some((false, source));
        }
    } else if let Some(pfx) = wildcard_underscore_prefix(tok) {
        if flag.starts_with(pfx) {
            *state = Some((true, source));
        }
    } else if tok == flag {
        *state = Some((true, source));
    }
}

fn apply_profile_defaults_node(
    state: &mut Option<(bool, &'static str)>,
    map: &BTreeMap<String, String>,
    flag: &str,
    use_expand: &[String],
    use_expand_unprefixed: &[String],
) {
    const SRC: &str = "profile defaults";
    for k in use_expand_unprefixed {
        if let Some(val) = map.get(k) {
            for tok in val.split_whitespace() {
                apply_use_token(state, tok, SRC, flag);
            }
        }
    }
    for var in use_expand {
        let Some(val) = map.get(var) else {
            continue;
        };
        let prefix = format!("{}_", var.to_ascii_lowercase());
        if !flag.starts_with(&prefix) {
            continue;
        }
        for tok in val.split_whitespace() {
            if let Some(neg) = tok.strip_prefix('-') {
                if format!("{prefix}{neg}") == flag {
                    *state = Some((false, SRC));
                }
            } else if format!("{prefix}{tok}") == flag {
                *state = Some((true, SRC));
            }
        }
    }
    if let Some(u) = map.get("USE") {
        for tok in u.split_whitespace() {
            apply_use_token(state, tok, SRC, flag);
        }
    }
}

fn apply_var_layer(
    state: &mut Option<(bool, &'static str)>,
    map: &BTreeMap<String, String>,
    source: &'static str,
    extra_pkg_use: &[&[String]],
    flag: &str,
    use_expand: &[String],
    use_expand_unprefixed: &[String],
) {
    for k in use_expand_unprefixed {
        if let Some(val) = map.get(k) {
            for tok in val.split_whitespace() {
                apply_use_token(state, tok, source, flag);
            }
        }
    }
    if let Some(u) = map.get("USE") {
        for tok in u.split_whitespace() {
            apply_use_token(state, tok, source, flag);
        }
    }
    for tokens in extra_pkg_use {
        for tok in expand_colon_syntax(tokens) {
            apply_use_token(state, &tok, "package.use", flag);
        }
    }
    for var in use_expand {
        let Some(val) = map.get(var) else {
            continue;
        };
        let prefix = format!("{}_", var.to_ascii_lowercase());
        if !flag.starts_with(&prefix) {
            continue;
        }
        let incremental = INCREMENTALS.contains(&var.as_str());
        if !incremental && state.is_some_and(|(on, _)| on) {
            *state = Some((false, source));
        }
        for tok in val.split_whitespace() {
            if let Some(neg) = tok.strip_prefix('-') {
                if incremental && format!("{prefix}{neg}") == flag {
                    *state = Some((false, source));
                }
            } else if !tok.starts_with('+') && format!("{prefix}{tok}") == flag {
                *state = Some((true, source));
            }
        }
    }
}

fn use_report_json(report: &UseReport) -> Value {
    let expand = report
        .expand
        .as_ref()
        .map(|(var, desc)| json!({ "var": var, "description": desc }));
    let local: Vec<Value> = report
        .local
        .iter()
        .map(|(cpn, desc)| json!({ "cpn": cpn, "description": desc }))
        .collect();
    let suggestions: Vec<Value> = report
        .suggestions
        .iter()
        .map(|(flag, desc)| json!({ "flag": flag, "description": desc }))
        .collect();
    json!({
        "flag": report.flag,
        "found": report.found,
        "global": report.global,
        "expand": expand,
        "local": local,
        "global_status": {
            "state": report.global_status.state.as_str(),
            "source": report.global_status.source,
        },
        "suggestions": suggestions,
        "elapsed_ms": report.elapsed_ms,
    })
}

fn format_global_status(status: GlobalUseStatus, style: Style) -> String {
    let (color, text) = match status.state {
        GlobalUseState::Enabled => ("31;1", "enabled"),
        GlobalUseState::Disabled => ("34;1", "disabled"),
        GlobalUseState::Forced => ("31;1", "forced"),
        GlobalUseState::Masked => ("34;1", "masked"),
        GlobalUseState::NotSet => return style.paint("2", "not set"),
    };
    let label = style.paint(color, text);
    match status.source {
        Some(src) => format!("{label} {}", style.paint("2", &format!("({src})"))),
        None => label,
    }
}

fn format_use_report(report: &UseReport, verbosity: Verbosity, style: Style) -> String {
    if verbosity == Verbosity::Quiet {
        let first = report
            .global
            .as_deref()
            .or_else(|| report.expand.as_ref().map(|(_, d)| d.as_str()))
            .or_else(|| report.local.first().map(|(_, d)| d.as_str()));
        return match first {
            Some(desc) => format!("{desc}\n"),
            None => String::new(),
        };
    }

    let mut out = String::new();
    if !report.found {
        out.push_str(&format!(
            "No description found for USE flag '{}'.\n",
            report.flag
        ));
        if report.global_status.state != GlobalUseState::NotSet {
            out.push_str(&format!(
                "  {}  {}\n",
                style.paint("1", "Global USE:"),
                format_global_status(report.global_status, style),
            ));
        }
        if !report.suggestions.is_empty() {
            out.push_str(&format!("\n{}\n", style.paint("36;1", "Related flags:")));
            let width = report
                .suggestions
                .iter()
                .map(|(f, _)| f.len())
                .max()
                .unwrap_or(0)
                .min(36);
            for (flag, desc) in &report.suggestions {
                let pad = " ".repeat(width.saturating_sub(flag.len()) + 2);
                out.push_str(&format!("  {}{pad}{desc}\n", style.paint("36", flag)));
            }
        }
        return out;
    }

    let header_color = match report.global_status.state {
        GlobalUseState::Enabled | GlobalUseState::Forced => "31;1",
        GlobalUseState::Disabled | GlobalUseState::Masked => "34;1",
        GlobalUseState::NotSet => "1",
    };
    out.push_str(&format!(
        "{}  {}\n",
        style.paint("32;1", "*"),
        style.paint(header_color, &report.flag),
    ));
    out.push_str(&format!(
        "  {}  {}\n",
        style.paint("1", "Global USE:"),
        format_global_status(report.global_status, style),
    ));

    if let Some(desc) = &report.global {
        out.push_str(&format!("  {}      {desc}\n", style.paint("1", "Global:")));
    }
    if let Some((var, desc)) = &report.expand {
        out.push_str(&format!(
            "  {}  {}: {desc}\n",
            style.paint("1", "USE_EXPAND:"),
            style.paint("36;1", var),
        ));
    }
    if !report.local.is_empty() {
        let total = report.local.len();
        let noun = if total == 1 { "package" } else { "packages" };
        out.push_str(&format!(
            "  {}\n",
            style.paint("1", &format!("Local ({total} {noun}):")),
        ));
        let limit = if verbosity == Verbosity::Verbose {
            total
        } else {
            NORMAL_LOCAL_CAP
        };
        let shown = &report.local[..total.min(limit)];
        let width = shown
            .iter()
            .map(|(cpn, _)| cpn.len())
            .max()
            .unwrap_or(0)
            .min(40);
        for (cpn, desc) in shown {
            let pad = " ".repeat(width.saturating_sub(cpn.len()) + 2);
            out.push_str(&format!("    {}{pad}{desc}\n", style.paint("32", cpn)));
        }
        if total > limit {
            let hidden = total - limit;
            out.push_str(&format!(
                "    {}\n",
                style.paint("2", &format!("... and {hidden} more (use -v to show all)")),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use mortis_store::config::ProfileNode;

    use super::*;

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    #[test]
    fn normalizes_leading_plus_and_minus() {
        assert_eq!(normalize_flag_name("wayland").unwrap(), "wayland");
        assert_eq!(normalize_flag_name("+wayland").unwrap(), "wayland");
        assert_eq!(normalize_flag_name("-wayland").unwrap(), "wayland");
        assert_eq!(normalize_flag_name("  +-ssl  ").unwrap(), "ssl");
        assert!(normalize_flag_name("+").is_err());
        assert!(normalize_flag_name("---").is_err());
    }

    #[test]
    fn evaluates_global_use_status_across_profile_make_conf_env_and_modifiers() {
        let mut profile = ProfileNode::default();
        profile
            .make_defaults
            .insert("USE".into(), "ssl X nls".into());
        profile
            .make_defaults
            .insert("VIDEO_CARDS".into(), "intel".into());
        profile.use_force.push("forced_flag".into());
        profile.use_mask.push("masked_flag".into());

        let mut make_conf = BTreeMap::new();
        make_conf.insert("USE".into(), "wayland -X".into());
        make_conf.insert("VIDEO_CARDS".into(), "amdgpu".into());

        let mut env_overrides = BTreeMap::new();
        env_overrides.insert("USE".into(), "-nls env_on".into());

        let mut vars = BTreeMap::new();
        vars.insert("USE_EXPAND".into(), "VIDEO_CARDS".into());

        let mut config = PortageConfig {
            profiles: vec![profile],
            make_conf,
            env_overrides,
            vars,
            ..PortageConfig::default()
        };

        assert_eq!(
            eval_global_use_status(&config, "ssl", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("profile defaults"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "wayland", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "X", None),
            GlobalUseStatus {
                state: GlobalUseState::Disabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "nls", None),
            GlobalUseStatus {
                state: GlobalUseState::Disabled,
                source: Some("environment"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "env_on", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("environment"),
            }
        );
        // Non-incremental USE_EXPAND in make.conf overrides profile defaults.
        assert_eq!(
            eval_global_use_status(&config, "video_cards_amdgpu", Some("VIDEO_CARDS")),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "video_cards_intel", Some("VIDEO_CARDS")),
            GlobalUseStatus {
                state: GlobalUseState::Disabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "forced_flag", None),
            GlobalUseStatus {
                state: GlobalUseState::Forced,
                source: Some("profile use.force"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "masked_flag", None),
            GlobalUseStatus {
                state: GlobalUseState::Masked,
                source: Some("profile use.mask"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "debug", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );

        // CLI-USE-1 (Portage UseManager.getUseMask(pkg=None) / getUseForce(pkg=None)):
        // repository/overlay-level `profiles/use.{mask,force}` are repo-scoped and
        // MUST NOT leak into global `mortis use <flag>` status; only active profile
        // `use.{mask,force}` nodes apply globally (and child profiles can negate parent masks).
        config
            .repo_rules
            .push(mortis_store::config::RepoProfileRules {
                repo: "otherov".into(),
                use_mask: vec!["ov_masked".into()],
                use_force: vec!["ov_forced".into()],
                ..Default::default()
            });
        assert_eq!(
            eval_global_use_status(&config, "ov_masked", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "ov_forced", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );

        let mut child_profile = ProfileNode::default();
        child_profile.use_mask.push("-masked_flag".into());
        config.profiles.push(child_profile);
        assert_eq!(
            eval_global_use_status(&config, "masked_flag", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );

        // CLI-USE-1: `*/*` entries in `/etc/portage/package.use` belong to global `conf`
        // (including `USE_EXPAND:` colon syntax), while per-package entries do not.
        config.user_package_use.push((
            "*/*".into(),
            vec!["starflag".into(), "ABI_X86:".into(), "32".into()],
        ));
        config
            .user_package_use
            .push(("app-misc/only".into(), vec!["pkg_only_flag".into()]));
        assert_eq!(
            eval_global_use_status(&config, "starflag", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("package.use"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "abi_x86_32", Some("ABI_X86")),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("package.use"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "pkg_only_flag", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );

        // CLI-USE-1: USE wildcards apply strictly to `_*`-suffixed tokens (`foo_*`),
        // NEVER arbitrary `foo*` (Portage `config.py:2909, 2918`).
        config.make_conf.insert(
            "USE".into(),
            "foo* bar_* baz_one -baz* qux_one -qux_*".into(),
        );
        assert_eq!(
            eval_global_use_status(&config, "foobar", None),
            GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "bar_two", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "baz_one", None),
            GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("make.conf"),
            }
        );
        assert_eq!(
            eval_global_use_status(&config, "qux_one", None),
            GlobalUseStatus {
                state: GlobalUseState::Disabled,
                source: Some("make.conf"),
            }
        );
    }

    #[test]
    fn formats_found_truncated_verbose_quiet_and_missing_reports() {
        let local: Vec<(String, String)> = (1..=23)
            .map(|i| (format!("app-misc/pkg-{i:02}"), format!("Local desc {i}")))
            .collect();
        let report = UseReport {
            flag: "wayland".into(),
            found: true,
            global: Some("Enable dev-libs/wayland backend".into()),
            expand: Some(("VIDEO_CARDS".into(), "GPU driver".into())),
            local,
            global_status: GlobalUseStatus {
                state: GlobalUseState::Enabled,
                source: Some("make.conf"),
            },
            suggestions: Vec::new(),
            elapsed_ms: 3,
        };

        let normal = format_use_report(&report, Verbosity::Normal, PLAIN);
        assert!(normal.contains("*  wayland\n"), "{normal}");
        assert!(normal.contains("Global USE:  enabled (make.conf)\n"));
        assert!(normal.contains("Global:      Enable dev-libs/wayland backend\n"));
        assert!(normal.contains("USE_EXPAND:  VIDEO_CARDS: GPU driver\n"));
        assert!(normal.contains("Local (23 packages):\n"));
        assert!(normal.contains("app-misc/pkg-20"));
        assert!(!normal.contains("app-misc/pkg-21"));
        assert!(normal.contains("... and 3 more (use -v to show all)"));
        assert!(!normal.contains('\x1b'));

        let verbose = format_use_report(&report, Verbosity::Verbose, PLAIN);
        assert!(verbose.contains("app-misc/pkg-23"));
        assert!(!verbose.contains("use -v to show all"));

        let quiet = format_use_report(&report, Verbosity::Quiet, ANSI);
        assert_eq!(quiet, "Enable dev-libs/wayland backend\n");
        assert!(!quiet.contains('\x1b'));

        let colored = format_use_report(&report, Verbosity::Normal, ANSI);
        assert!(colored.contains("\x1b[31;1mwayland\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[31;1menabled\x1b[0m"), "{colored:?}");

        let doc = use_report_json(&report);
        assert_eq!(doc["flag"], "wayland");
        assert_eq!(doc["found"], true);
        assert_eq!(doc["expand"]["var"], "VIDEO_CARDS");
        assert_eq!(doc["local"].as_array().unwrap().len(), 23);
        assert_eq!(doc["global_status"]["state"], "enabled");
        assert_eq!(doc["global_status"]["source"], "make.conf");

        // Missing flag with suggestions.
        let missing = UseReport {
            flag: "gpu".into(),
            found: false,
            global: None,
            expand: None,
            local: Vec::new(),
            global_status: GlobalUseStatus {
                state: GlobalUseState::NotSet,
                source: None,
            },
            suggestions: vec![("video_cards_amdgpu".into(), "AMDGPU driver".into())],
            elapsed_ms: 2,
        };
        let miss_out = format_use_report(&missing, Verbosity::Normal, PLAIN);
        assert!(miss_out.contains("No description found for USE flag 'gpu'."));
        assert!(miss_out.contains("Related flags:"));
        assert!(miss_out.contains("video_cards_amdgpu"));
        assert_eq!(format_use_report(&missing, Verbosity::Quiet, PLAIN), "");
    }
}
