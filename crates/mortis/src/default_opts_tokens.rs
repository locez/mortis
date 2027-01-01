//! `ExplicitFlags` bitset and shell-quote-aware `EMERGE_DEFAULT_OPTS` tokenizer.

use crate::flag_spec::apply::BinpkgState;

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
    /// `--newrepo`
    pub(crate) newrepo: bool,
    /// `-U` / `--changed-use`
    pub(crate) changed_use: bool,
    /// `--changed-deps[=y|n]`
    pub(crate) changed_deps: bool,
    /// `--complete-graph[=y|n]`
    pub(crate) complete_graph: bool,
    /// `--selective[=y|n]`
    pub(crate) selective: bool,
    /// `-e` / `--emptytree`
    pub(crate) empty_tree: bool,
    /// `-k` / `--usepkg`
    pub(crate) usepkg: bool,
    /// `-g` / `--getbinpkg`
    pub(crate) getbinpkg: bool,
    /// `-K` / `--usepkgonly`
    pub(crate) usepkgonly: bool,
    /// `-G` / `--getbinpkgonly`
    pub(crate) getbinpkgonly: bool,
    /// Raw 4-flag CLI binpkg state captured by `args_solver`.
    pub(crate) binpkg_cli: Option<BinpkgState>,
    /// Raw 4-flag `EMERGE_DEFAULT_OPTS` binpkg state carried for `--resume` layering.
    pub(crate) binpkg_env: Option<BinpkgState>,
    /// `-1` / `--oneshot`
    pub(crate) oneshot: bool,
    /// `-n` / `--noreplace`
    pub(crate) noreplace: bool,
    /// `--changed-slot[=y|n]`
    pub(crate) changed_slot: bool,
    /// `--with-bdeps`
    pub(crate) with_bdeps: bool,
    /// `--with-bdeps-auto`
    pub(crate) with_bdeps_auto: bool,
    /// `--dynamic-deps`
    pub(crate) dynamic_deps: bool,
    /// `--binpkg-respect-use`
    pub(crate) binpkg_respect_use: bool,
    /// `--rebuilt-binaries`
    pub(crate) rebuilt_binaries: bool,
    /// `--binpkg-changed-deps`
    pub(crate) binpkg_changed_deps: bool,
    /// `--rebuilt-binaries-timestamp`
    pub(crate) rebuilt_binaries_timestamp: bool,
    /// `--binpkg-respect-user-patches`
    pub(crate) binpkg_respect_user_patches: bool,
    /// `--rebuild-if-new-slot`
    pub(crate) rebuild_if_new_slot: bool,
    /// `--ignore-built-slot-operator-deps`
    pub(crate) ignore_built_slot_operator_deps: bool,
    /// `--usepkg-exclude-live`
    pub(crate) usepkg_exclude_live: bool,
    /// `--exclude`
    pub(crate) exclude: bool,
    /// `--usepkg-exclude`
    pub(crate) usepkg_exclude: bool,
    /// `--usepkg-include`
    pub(crate) usepkg_include: bool,
    /// `--getbinpkg-exclude`
    pub(crate) getbinpkg_exclude: bool,
    /// `--getbinpkg-include`
    pub(crate) getbinpkg_include: bool,
    /// `--buildpkg-exclude`
    pub(crate) buildpkg_exclude: bool,
    /// `-j` / `--jobs`
    pub(crate) jobs: bool,
    /// `-l` / `--load-average`
    pub(crate) load_average: bool,
    /// `-a` / `--ask` or `-y` / `--yes`
    pub(crate) ask: bool,
    /// `--keep-going`
    pub(crate) keep_going: bool,
    /// `-p` / `--pretend` / `--dry-run`
    pub(crate) dry_run: bool,
    /// `-v` / `--verbose` / `-q` / `--quiet`
    pub(crate) verbosity: bool,
    /// `--color`
    pub(crate) color: bool,
    /// `--autounmask[=y|n]`
    pub(crate) autounmask: bool,
    /// `--autounmask-write[=y|n]`
    pub(crate) autounmask_write: bool,
    /// `--autounmask-continue[=y|n|auto]`
    pub(crate) autounmask_continue: bool,
    /// `--autounmask-license[=y|n]`
    pub(crate) autounmask_license: bool,
    /// `--autounmask-keep-masks[=y|n]`
    pub(crate) autounmask_keep_masks: bool,
    /// `--autounmask-keep-keywords[=y|n]`
    pub(crate) autounmask_keep_keywords: bool,
    /// `--autounmask-use[=y|n]`
    pub(crate) autounmask_use: bool,
    /// `--autounmask-backtrack[=y|n]`
    pub(crate) autounmask_backtrack: bool,
    /// `--autounmask-unrestricted-atoms[=y|n]`
    pub(crate) autounmask_unrestricted_atoms: bool,
    /// `--autounmask-only[=y|n]`
    pub(crate) autounmask_only: bool,
    /// `-t` / `--tree[=y|n]`
    pub(crate) tree: bool,
    /// `--verbose-conflicts`
    pub(crate) verbose_conflicts: bool,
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
