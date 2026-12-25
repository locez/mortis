//! `EMERGE_DEFAULT_OPTS` parsing and inheritance for `mortis resolve`,
//! `mortis weave`, `mortis upgrade`, and native `mortis fetch`.
//!
//! Explicit CLI flags always take precedence over `EMERGE_DEFAULT_OPTS`,
//! harmless Portage-only display/backtrack options are silently ignored, and
//! inherited `--ask` is automatically suppressed under `--dry-run`, `-p`,
//! `--json`, `--ndjson`, or explicit `--ask=n`.

use mortis_plan::{DepcleanRequest, ExecOptions, ResolveRequest};
use mortis_store::config::PortageConfig;

use crate::args::Output;

/// Tracks which flags were explicitly set on the command line so
/// `EMERGE_DEFAULT_OPTS` never overrides user-supplied CLI arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExplicitFlags {
    /// `--ignore-default-opts` was passed on CLI.
    pub(crate) ignore_default_opts: bool,
    /// `-u` / `--update`
    pub(crate) update: bool,
    /// `-D` / `--deep`
    pub(crate) deep: bool,
    /// `-N` / `--newuse`
    pub(crate) newuse: bool,
    /// `-U` / `--changed-use`
    pub(crate) changed_use: bool,
    /// `-k` / `--usepkg`
    pub(crate) usepkg: bool,
    /// `-g` / `--getbinpkg`
    pub(crate) getbinpkg: bool,
    /// `-K` / `--usepkgonly`
    pub(crate) usepkgonly: bool,
    /// `-G` / `--getbinpkgonly`
    pub(crate) getbinpkgonly: bool,
    /// `-1` / `--oneshot`
    pub(crate) oneshot: bool,
    /// `-n` / `--noreplace`
    pub(crate) noreplace: bool,
    /// `--changed-slot`
    pub(crate) changed_slot: bool,
    /// `--with-bdeps`
    pub(crate) with_bdeps: bool,
    /// `--dynamic-deps`
    pub(crate) dynamic_deps: bool,
    /// `--binpkg-respect-use`
    pub(crate) binpkg_respect_use: bool,
    /// `-j` / `--jobs`
    pub(crate) jobs: bool,
    /// `-l` / `--load-average`
    pub(crate) load_average: bool,
    /// `-a` / `--ask`
    pub(crate) ask: bool,
    /// `--keep-going`
    pub(crate) keep_going: bool,
    /// `-p` / `--pretend` / `--dry-run`
    pub(crate) dry_run: bool,
}

/// Shell-quote-aware tokenization of an `EMERGE_DEFAULT_OPTS` string.
pub(crate) fn tokenize_default_opts(raw: &str) -> Vec<String> {
    #[derive(Clone, Copy)]
    enum Quote {
        Single,
        Double,
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<Quote> = None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(Quote::Single) => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some(Quote::Double) => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push('\\');
                    }
                }
                _ => cur.push(ch),
            },
            None => match ch {
                '\'' => {
                    quote = Some(Quote::Single);
                    in_token = true;
                }
                '"' => {
                    quote = Some(Quote::Double);
                    in_token = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                _ => {
                    cur.push(ch);
                    in_token = true;
                }
            },
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn config_tokens(config: &PortageConfig) -> Vec<String> {
    if let Some(raw) = config.var("EMERGE_DEFAULT_OPTS") {
        tokenize_default_opts(raw)
    } else {
        config.emerge_default_opts.clone()
    }
}

fn parse_bool(val: &str) -> Option<bool> {
    match val {
        "y" | "yes" | "true" | "1" => Some(true),
        "n" | "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_pos_usize(val: &str) -> Option<usize> {
    val.parse::<usize>().ok().filter(|&n| n >= 1)
}

fn parse_pos_f64(val: &str) -> Option<f64> {
    val.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
}

/// Applies solver-only defaults from `EMERGE_DEFAULT_OPTS` (`resolve`, native `fetch`).
pub(crate) fn apply_solver_defaults(
    config: &PortageConfig,
    req: &mut ResolveRequest,
    explicit: &ExplicitFlags,
) {
    if explicit.ignore_default_opts {
        return;
    }
    let tokens = config_tokens(config);
    apply_tokens(&tokens, req, None, None, None, Output::Human, explicit);
}

/// Applies prune-safe defaults from `EMERGE_DEFAULT_OPTS` (`--ask`,
/// `--with-bdeps`, `--dynamic-deps`, `--keep-going`, `--quiet`/`--verbose`
/// ignored harmlessly). Leaves `req.with_bdeps` as `None` when unspecified so
/// depclean uses Portage's `true` default.
pub(crate) fn apply_prune_defaults(
    config: &PortageConfig,
    req: &mut DepcleanRequest,
    dry_run: bool,
    keep_going: &mut bool,
    ask: &mut bool,
    output: Output,
    explicit: &ExplicitFlags,
) {
    if explicit.ignore_default_opts {
        return;
    }
    let tokens = config_tokens(config);
    let mut tmp_req = ResolveRequest::default();
    let mut tmp_exec = ExecOptions {
        dry_run,
        keep_going: *keep_going,
        ..ExecOptions::default()
    };
    apply_tokens(
        &tokens,
        &mut tmp_req,
        Some(&mut tmp_exec),
        Some(ask),
        Some(&mut req.dynamic_deps),
        output,
        explicit,
    );
    if !explicit.with_bdeps && tmp_req.with_bdeps.is_some() {
        req.with_bdeps = tmp_req.with_bdeps;
    }
    if !explicit.keep_going {
        *keep_going = tmp_exec.keep_going;
    }
    if dry_run || output != Output::Human {
        *ask = false;
    }
}

/// Applies solver + execution defaults from `EMERGE_DEFAULT_OPTS` (`weave`, `upgrade`).
pub(crate) fn apply_weave_defaults(
    config: &PortageConfig,
    req: &mut ResolveRequest,
    exec: &mut ExecOptions,
    pretend: bool,
    ask: &mut bool,
    output: Output,
    explicit: &ExplicitFlags,
) {
    if explicit.ignore_default_opts {
        return;
    }
    let tokens = config_tokens(config);
    apply_tokens(&tokens, req, Some(exec), Some(ask), None, output, explicit);
    exec.oneshot = req.oneshot;
    if pretend || exec.dry_run || output != Output::Human {
        *ask = false;
    }
}

fn apply_tokens(
    tokens: &[String],
    req: &mut ResolveRequest,
    mut exec: Option<&mut ExecOptions>,
    mut ask: Option<&mut bool>,
    mut dynamic_deps: Option<&mut bool>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        i += 1;
        if let Some(long) = tok.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long, None),
            };
            apply_long(
                name,
                inline,
                tokens,
                &mut i,
                req,
                exec.as_deref_mut(),
                ask.as_deref_mut(),
                dynamic_deps.as_deref_mut(),
                output,
                explicit,
            );
        } else if let Some(cluster) = tok.strip_prefix('-')
            && !cluster.is_empty()
        {
            apply_short_cluster(
                cluster,
                tokens,
                &mut i,
                req,
                exec.as_deref_mut(),
                ask.as_deref_mut(),
                output,
                explicit,
            );
        }
        // Stray non-option tokens (e.g. arguments of ignored Portage display
        // options like `--backtrack 30`) are silently skipped.
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_long(
    name: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    req: &mut ResolveRequest,
    exec: Option<&mut ExecOptions>,
    ask: Option<&mut bool>,
    dynamic_deps: Option<&mut bool>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let opt_bool = |v: Option<&str>| v.map_or(Some(true), parse_bool);
    let next_opt_bool = |v: Option<&str>, tokens: &[String], idx: &mut usize| -> Option<bool> {
        if let Some(raw) = v {
            return parse_bool(raw);
        }
        if let Some(next) = tokens.get(*idx)
            && !next.starts_with('-')
            && let Some(b) = parse_bool(next)
        {
            *idx += 1;
            return Some(b);
        }
        Some(true)
    };
    match name {
        "update" if !explicit.update => req.update = true,
        "deep" if !explicit.deep => req.deep = true,
        "newuse" if !explicit.newuse => req.newuse = true,
        "changed-use" if !explicit.changed_use => req.changed_use = true,
        "oneshot" if !explicit.oneshot => req.oneshot = true,
        "noreplace" if !explicit.noreplace => req.noreplace = true,
        "changed-slot" if !explicit.changed_slot => req.changed_slot = true,
        "usepkg" if !explicit.usepkg => {
            if let Some(on) = opt_bool(inline) {
                req.usepkg = on;
            }
        }
        "getbinpkg" => {
            if let Some(on) = opt_bool(inline) {
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    req.getbinpkg = on;
                }
                if on && !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
        }
        "usepkgonly" => {
            if let Some(on) = opt_bool(inline) {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    req.usepkgonly = on;
                }
                if on && !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
        }
        "getbinpkgonly" => {
            if let Some(on) = opt_bool(inline) {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    req.usepkgonly = on;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    req.getbinpkg = on;
                }
                if on && !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
        }
        "with-bdeps" if !explicit.with_bdeps => {
            let val = inline.or_else(|| {
                let n = tokens.get(*idx).filter(|t| !t.starts_with('-'))?;
                *idx += 1;
                Some(n.as_str())
            });
            if let Some(b) = val.and_then(parse_bool) {
                req.with_bdeps = Some(b);
            }
        }
        "dynamic-deps" => {
            let val = inline.or_else(|| {
                let n = tokens.get(*idx).filter(|t| !t.starts_with('-'))?;
                *idx += 1;
                Some(n.as_str())
            });
            if let (Some(dd), Some(b)) = (dynamic_deps, val.and_then(parse_bool))
                && !explicit.dynamic_deps
            {
                *dd = b;
            }
        }
        "binpkg-respect-use" if !explicit.binpkg_respect_use => {
            let val = inline.or_else(|| {
                let n = tokens.get(*idx).filter(|t| !t.starts_with('-'))?;
                *idx += 1;
                Some(n.as_str())
            });
            if let Some(b) = val.and_then(parse_bool) {
                req.binpkg_respect_use = Some(b);
            }
        }
        "jobs" => {
            let parsed = if let Some(raw) = inline {
                parse_pos_usize(raw)
            } else if let Some(n) = tokens.get(*idx).and_then(|t| parse_pos_usize(t)) {
                *idx += 1;
                Some(n)
            } else {
                // Bare `--jobs` in Portage means parallel up to available CPUs.
                Some(std::thread::available_parallelism().map_or(1, usize::from))
            };
            if let (Some(ex), Some(n)) = (exec, parsed)
                && !explicit.jobs
            {
                ex.jobs = n;
            }
        }
        "load-average" => {
            let parsed = if let Some(raw) = inline {
                parse_pos_f64(raw)
            } else if let Some(v) = tokens.get(*idx).and_then(|t| parse_pos_f64(t)) {
                *idx += 1;
                Some(v)
            } else {
                None
            };
            if let (Some(ex), Some(v)) = (exec, parsed)
                && !explicit.load_average
            {
                ex.load_average = Some(v);
            }
        }
        "keep-going" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(ex) = exec
                && !explicit.keep_going
            {
                ex.keep_going = on;
            }
        }
        "ask" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(ask_ref) = ask
                && !explicit.ask
                && !explicit.dry_run
                && output == Output::Human
            {
                *ask_ref = on;
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_short_cluster(
    cluster: &str,
    tokens: &[String],
    idx: &mut usize,
    req: &mut ResolveRequest,
    mut exec: Option<&mut ExecOptions>,
    mut ask: Option<&mut bool>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let mut chars = cluster.char_indices().peekable();
    while let Some((pos, ch)) = chars.next() {
        match ch {
            'u' if !explicit.update => req.update = true,
            'D' if !explicit.deep => req.deep = true,
            'N' if !explicit.newuse => req.newuse = true,
            'U' if !explicit.changed_use => req.changed_use = true,
            '1' if !explicit.oneshot => req.oneshot = true,
            'n' if !explicit.noreplace => req.noreplace = true,
            'k' if !explicit.usepkg => req.usepkg = true,
            'g' => {
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    req.getbinpkg = true;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
            'K' => {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    req.usepkgonly = true;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
            'G' => {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    req.usepkgonly = true;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    req.getbinpkg = true;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    req.usepkg = true;
                }
            }
            'a' => {
                if let Some(ask_ref) = ask.as_deref_mut()
                    && !explicit.ask
                    && !explicit.dry_run
                    && output == Output::Human
                {
                    *ask_ref = true;
                }
            }
            'j' => {
                let rest = &cluster[pos + 1..];
                let parsed = if !rest.is_empty() {
                    let n = parse_pos_usize(rest);
                    if n.is_some() {
                        // Consumed remainder of cluster (e.g. `-j4`).
                        while chars.next().is_some() {}
                    }
                    n
                } else if let Some(n) = tokens.get(*idx).and_then(|t| parse_pos_usize(t)) {
                    *idx += 1;
                    Some(n)
                } else {
                    Some(std::thread::available_parallelism().map_or(1, usize::from))
                };
                if let (Some(ex), Some(n)) = (exec.as_deref_mut(), parsed)
                    && !explicit.jobs
                {
                    ex.jobs = n;
                }
            }
            'l' => {
                let rest = &cluster[pos + 1..];
                let parsed = if !rest.is_empty() {
                    let v = parse_pos_f64(rest);
                    if v.is_some() {
                        while chars.next().is_some() {}
                    }
                    v
                } else if let Some(v) = tokens.get(*idx).and_then(|t| parse_pos_f64(t)) {
                    *idx += 1;
                    Some(v)
                } else {
                    None
                };
                if let (Some(ex), Some(v)) = (exec.as_deref_mut(), parsed)
                    && !explicit.load_average
                {
                    ex.load_average = Some(v);
                }
            }
            // Harmless Portage display/query flags (`-v`, `-q`, `-t`, etc.) are ignored.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(raw: &str) -> PortageConfig {
        let mut cfg = PortageConfig::default();
        cfg.vars
            .insert("EMERGE_DEFAULT_OPTS".into(), raw.to_owned());
        cfg
    }

    #[test]
    fn shell_tokenizer_handles_quotes_and_escapes() {
        let toks = tokenize_default_opts(
            "--jobs 4 --load-average=28.0 --ask --exclude='dev-lang/rust' --msg \"a b\\\"c\" foo\\ bar",
        );
        assert_eq!(
            toks,
            [
                "--jobs",
                "4",
                "--load-average=28.0",
                "--ask",
                "--exclude=dev-lang/rust",
                "--msg",
                "a b\"c",
                "foo bar"
            ]
        );
    }

    #[test]
    fn weave_inherits_make_conf_defaults_and_honors_cli_overrides() {
        let cfg = cfg_with(
            "--jobs 4 --load-average=28.0 --ask --verbose --backtrack 30 \
             --color=y --tree --autounmask=n --keep-going=y --with-bdeps=y -g",
        );
        // 1. Default weave inherits everything relevant and ignores harmless flags.
        let mut req = ResolveRequest::default();
        let mut exec = ExecOptions::default();
        let mut ask = false;
        apply_weave_defaults(
            &cfg,
            &mut req,
            &mut exec,
            false,
            &mut ask,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert_eq!(exec.jobs, 4);
        assert_eq!(exec.load_average, Some(28.0));
        assert!(ask && exec.keep_going);
        assert!(req.getbinpkg && req.usepkg && req.with_bdeps == Some(true));

        // 2. Explicit CLI flags override EMERGE_DEFAULT_OPTS.
        let mut req2 = ResolveRequest {
            with_bdeps: Some(false),
            ..ResolveRequest::default()
        };
        let mut exec2 = ExecOptions {
            jobs: 8,
            load_average: Some(12.0),
            keep_going: false,
            ..ExecOptions::default()
        };
        let mut ask2 = false;
        let explicit = ExplicitFlags {
            jobs: true,
            load_average: true,
            ask: true,
            keep_going: true,
            with_bdeps: true,
            ..ExplicitFlags::default()
        };
        apply_weave_defaults(
            &cfg,
            &mut req2,
            &mut exec2,
            false,
            &mut ask2,
            Output::Human,
            &explicit,
        );
        assert_eq!(exec2.jobs, 8);
        assert_eq!(exec2.load_average, Some(12.0));
        assert!(!ask2 && !exec2.keep_going);
        assert_eq!(req2.with_bdeps, Some(false));

        // 3. Inherited --ask is suppressed on --dry-run and --json/--ndjson.
        for (dry, out) in [
            (true, Output::Human),
            (false, Output::Json),
            (false, Output::Ndjson),
        ] {
            let mut req3 = ResolveRequest::default();
            let mut exec3 = ExecOptions {
                dry_run: dry,
                ..ExecOptions::default()
            };
            let mut ask3 = false;
            let exp3 = ExplicitFlags {
                dry_run: dry,
                ..ExplicitFlags::default()
            };
            apply_weave_defaults(&cfg, &mut req3, &mut exec3, false, &mut ask3, out, &exp3);
            assert!(!ask3, "dry={dry} out={out:?}");
            assert_eq!(exec3.jobs, 4);
        }

        // 4. --ignore-default-opts disables inheritance completely.
        let mut req4 = ResolveRequest::default();
        let mut exec4 = ExecOptions::default();
        let mut ask4 = false;
        let exp4 = ExplicitFlags {
            ignore_default_opts: true,
            ..ExplicitFlags::default()
        };
        apply_weave_defaults(
            &cfg,
            &mut req4,
            &mut exec4,
            false,
            &mut ask4,
            Output::Human,
            &exp4,
        );
        assert_eq!(exec4.jobs, 1);
        assert_eq!(exec4.load_average, None);
        assert!(!ask4 && !req4.getbinpkg);
    }

    #[test]
    fn resolve_inherits_solver_only_and_handles_short_clusters() {
        let cfg = cfg_with("-uDNj6 -l 10.5 --ask --binpkg-respect-use=y");
        let mut req = ResolveRequest::default();
        apply_solver_defaults(&cfg, &mut req, &ExplicitFlags::default());
        assert!(req.update && req.deep && req.newuse);
        assert_eq!(req.binpkg_respect_use, Some(true));

        let mut req_w = ResolveRequest::default();
        let mut exec_w = ExecOptions::default();
        let mut ask_w = false;
        apply_weave_defaults(
            &cfg,
            &mut req_w,
            &mut exec_w,
            false,
            &mut ask_w,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert_eq!(exec_w.jobs, 6);
        assert_eq!(exec_w.load_average, Some(10.5));
        assert!(ask_w);
    }

    #[test]
    fn prune_inherits_ask_with_bdeps_and_keep_going_preserving_none_default() {
        // Without `--with-bdeps` in EMERGE_DEFAULT_OPTS, `req.with_bdeps` stays `None`.
        let cfg = cfg_with("--jobs 4 --ask --verbose --keep-going=y");
        let mut req = DepcleanRequest::default();
        let mut keep_going = false;
        let mut ask = false;
        apply_prune_defaults(
            &cfg,
            &mut req,
            false,
            &mut keep_going,
            &mut ask,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert_eq!(req.with_bdeps, None);
        assert!(req.dynamic_deps);
        assert!(ask && keep_going);

        // Explicit `--with-bdeps=n` & `--dynamic-deps=n` in EMERGE_DEFAULT_OPTS are inherited.
        let cfg_nb = cfg_with("--with-bdeps=n --dynamic-deps=n --ask");
        let mut req_nb = DepcleanRequest::default();
        let mut kg = false;
        let mut ask_nb = false;
        apply_prune_defaults(
            &cfg_nb,
            &mut req_nb,
            true,
            &mut kg,
            &mut ask_nb,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert_eq!(req_nb.with_bdeps, Some(false));
        assert!(!req_nb.dynamic_deps);
        assert!(!ask_nb, "dry_run must suppress inherited --ask");

        // Space-separated `--dynamic-deps n` is also inherited cleanly.
        let cfg_sp = cfg_with("--dynamic-deps n");
        let mut req_sp = DepcleanRequest::default();
        apply_prune_defaults(
            &cfg_sp,
            &mut req_sp,
            false,
            &mut kg,
            &mut ask_nb,
            Output::Human,
            &ExplicitFlags::default(),
        );
        assert!(!req_sp.dynamic_deps);

        // Explicit CLI `--with-bdeps=y --dynamic-deps=y` override EMERGE_DEFAULT_OPTS.
        let mut req_ov = DepcleanRequest {
            with_bdeps: Some(true),
            dynamic_deps: true,
            ..DepcleanRequest::default()
        };
        let exp = ExplicitFlags {
            with_bdeps: true,
            dynamic_deps: true,
            ask: true,
            ..ExplicitFlags::default()
        };
        apply_prune_defaults(
            &cfg_nb,
            &mut req_ov,
            false,
            &mut kg,
            &mut ask_nb,
            Output::Human,
            &exp,
        );
        assert_eq!(req_ov.with_bdeps, Some(true));
        assert!(req_ov.dynamic_deps);
        assert!(!ask_nb);
    }
}
