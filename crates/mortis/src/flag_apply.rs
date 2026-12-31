//! Shared declarative option bindings driving `args_solver`, `default_opts`,
//! and `resume_opts` from the single `flag_defs::FLAGS` descriptor table.

use lexopt::ValueExt as _;
use mortis_plan::{ExecOptions, ResolveRequest};
use serde_json::Value;

use crate::args::{
    SolverMode, Verbosity, opt_autounmask_continue, opt_deep, opt_jobs, opt_yes_no, parse_color,
    parse_load_average, parse_yes_no, push_filter_atoms,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::{FlagSpec, ValueKind};
use crate::hook_exec::{AutounmaskContinue, AutounmaskOptions};
use crate::output::ColorChoice;

/// Number of repeatable atom filter lists on [`mortis_plan::SelectionPolicy`].
pub(crate) const ATOM_LIST_COUNT: usize = 6;

/// Zero-cost `const` field lens binding a `FlagSpec` directly to a field on
/// [`ResolveRequest`] and its corresponding override bit on [`ExplicitFlags`].
pub(crate) struct FieldLens<T: 'static> {
    pub(crate) get: fn(&ResolveRequest) -> &T,
    pub(crate) get_mut: fn(&mut ResolveRequest) -> &mut T,
    pub(crate) exp: fn(&ExplicitFlags) -> bool,
    pub(crate) mark: fn(&mut ExplicitFlags),
}

impl<T: 'static> Clone for FieldLens<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static> Copy for FieldLens<T> {}

/// Binary-package selection flags (`-k`, `-g`, `-K`, `-G`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinpkgFlag {
    Usepkg,
    Getbinpkg,
    Usepkgonly,
    Getbinpkgonly,
}

/// Declarative binding from a [`FlagSpec`] to its target state across
/// `args_solver`, `default_opts`, and `resume_opts`.
#[derive(Clone, Copy)]
pub(crate) enum OptBinding {
    ReqBool(FieldLens<bool>),
    ReqOptBool(FieldLens<Option<bool>>),
    AtomList(u8, FieldLens<Vec<String>>),
    Binpkg(BinpkgFlag),
    Deep,
    Select,
    RebuiltBinariesTimestamp,
    AutounmaskWrite,
    AutounmaskContinue,
    AutounmaskOnly,
    KeepGoing,
    Jobs,
    LoadAverage,
    Ask,
    Yes,
    Tree,
    Verbose,
    Quiet,
    Color,
    Pretend,
    DryRun,
}

/// Portage 3.0.83 `mtimedb["resume"]["myopts"]` encoding format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MyoptFormat {
    /// `true` -> `Bool(true)`, explicit `false` -> `"n"`, default `false` -> omitted.
    Bool,
    /// `Some(true)` -> `Bool(true)`, `Some(false)` -> `"n"`, `None` -> omitted.
    OptBoolPortage,
    /// `Some(true)` -> `"y"`, `Some(false)` -> `"n"`, `None` -> omitted.
    OptYn,
    /// Always serialized as `"y"` or `"n"` (e.g. `--dynamic-deps`).
    AlwaysYn,
    /// Finite depth -> integer `N`, unlimited -> `Bool(true)`, explicit off -> `"n"`.
    Deep,
    /// `Some(n)` -> integer `n`, `None` -> omitted.
    OptU64,
    /// Non-empty `Vec<String>` -> JSON array of strings.
    AtomList,
}

/// Participation of a [`FlagSpec`] in `mtimedb["resume"]["myopts"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResumePolicy {
    /// Untracked by `resume_opts` (unknown Portage keys pass through untouched).
    Unmanaged,
    /// Ephemeral UI/mode flag: omitted on save, ignored on restore, stripped from stale `myopts`.
    Ephemeral,
    /// Restored if present in Portage `myopts`, never emitted directly (`--select`).
    RestoreOnly,
    /// Persisted and restored via [`MyoptFormat`].
    Persist(MyoptFormat),
}

/// Snapshot of explicit CLI binpkg negations shared by `default_opts` and
/// `resume_opts` so `--usepkg=n` blocks inherited/restored `-g`/`-K`/`-G` and
/// `--getbinpkg=n` blocks inherited/restored `-G`.
#[derive(Clone, Copy)]
pub(crate) struct BinpkgLocks {
    pub(crate) no_usepkg: bool,
    pub(crate) no_getbinpkg: bool,
    pub(crate) no_usepkgonly: bool,
    pub(crate) no_getbinpkgonly: bool,
}

impl BinpkgLocks {
    pub(crate) fn from_state(req: &ResolveRequest, explicit: &ExplicitFlags) -> Self {
        Self {
            no_usepkg: explicit.usepkg && !req.binpkg.usepkg,
            no_getbinpkg: explicit.getbinpkg && !req.binpkg.getbinpkg,
            no_usepkgonly: explicit.usepkgonly && !req.binpkg.usepkgonly,
            no_getbinpkgonly: explicit.getbinpkgonly
                && !req.binpkg.getbinpkg
                && !req.binpkg.usepkgonly,
        }
    }
}

/// Applies an inherited (`EMERGE_DEFAULT_OPTS`) or restored (`mtimedb myopts`)
/// binpkg flag respecting explicit CLI locks.
pub(crate) fn apply_inherited_binpkg(
    flag: BinpkgFlag,
    on: bool,
    req: &mut ResolveRequest,
    explicit: &ExplicitFlags,
    locks: BinpkgLocks,
) {
    match flag {
        BinpkgFlag::Usepkg => {
            if !explicit.usepkg {
                req.binpkg.usepkg = on;
                if !on {
                    if !explicit.getbinpkg {
                        req.binpkg.getbinpkg = false;
                    }
                    if !explicit.usepkgonly {
                        req.binpkg.usepkgonly = false;
                    }
                }
            }
        }
        BinpkgFlag::Getbinpkg => {
            if !on {
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    req.binpkg.getbinpkg = false;
                    req.binpkg.no_getbinpkg = true;
                }
                return;
            }
            if locks.no_usepkg || locks.no_getbinpkgonly {
                return;
            }
            if !explicit.getbinpkg && !explicit.getbinpkgonly {
                req.binpkg.getbinpkg = true;
                req.binpkg.no_getbinpkg = false;
            }
            if !explicit.usepkg && !explicit.getbinpkgonly {
                req.binpkg.usepkg = true;
            }
        }
        BinpkgFlag::Usepkgonly => {
            if locks.no_usepkg || locks.no_usepkgonly || locks.no_getbinpkgonly {
                return;
            }
            if !explicit.usepkgonly && !explicit.getbinpkgonly {
                req.binpkg.usepkgonly = on;
            }
            if on && !explicit.usepkg && !explicit.getbinpkgonly {
                req.binpkg.usepkg = true;
            }
        }
        BinpkgFlag::Getbinpkgonly => {
            if locks.no_usepkg
                || locks.no_getbinpkg
                || locks.no_usepkgonly
                || locks.no_getbinpkgonly
            {
                return;
            }
            if !explicit.usepkgonly && !explicit.getbinpkgonly {
                req.binpkg.usepkgonly = on;
            }
            if !explicit.getbinpkg && !explicit.getbinpkgonly {
                req.binpkg.getbinpkg = on;
                if on {
                    req.binpkg.no_getbinpkg = false;
                }
            }
            if on && !explicit.usepkg && !explicit.getbinpkgonly {
                req.binpkg.usepkg = true;
            }
        }
    }
}

/// Intermediate CLI binpkg flags finalized after parsing all tokens (PAR-12 & H5).
#[derive(Default)]
pub(crate) struct CliBinpkgState {
    usepkg: bool,
    getbinpkg: bool,
    getbinpkg_negated: bool,
    usepkgonly: bool,
    getbinpkgonly: bool,
}

impl CliBinpkgState {
    pub(crate) fn apply(&mut self, flag: BinpkgFlag, on: bool, explicit: &mut ExplicitFlags) {
        match flag {
            BinpkgFlag::Usepkg => {
                self.usepkg = on;
                if !on {
                    self.getbinpkg = false;
                    self.usepkgonly = false;
                    self.getbinpkgonly = false;
                }
                explicit.usepkg = true;
            }
            BinpkgFlag::Getbinpkg => {
                self.getbinpkg = on;
                self.getbinpkg_negated = !on;
                if !on {
                    self.getbinpkgonly = false;
                }
                explicit.getbinpkg = true;
            }
            BinpkgFlag::Usepkgonly => {
                self.usepkgonly = on;
                explicit.usepkgonly = true;
            }
            BinpkgFlag::Getbinpkgonly => {
                self.getbinpkgonly = on;
                explicit.getbinpkgonly = true;
            }
        }
    }

    pub(crate) fn finalize(self, req: &mut ResolveRequest) {
        req.binpkg.getbinpkg = self.getbinpkg || self.getbinpkgonly;
        req.binpkg.usepkgonly = self.usepkgonly || self.getbinpkgonly;
        req.binpkg.usepkg = self.usepkg || req.binpkg.getbinpkg || req.binpkg.usepkgonly;
        req.binpkg.no_getbinpkg = self.getbinpkg_negated && !req.binpkg.getbinpkg;
    }
}

/// Mutable state view passed into [`apply_cli_binding`] by `args_solver`.
pub(crate) struct CliApplyState<'a> {
    pub(crate) mode: SolverMode,
    pub(crate) req: &'a mut ResolveRequest,
    pub(crate) exec: &'a mut ExecOptions,
    pub(crate) autounmask: &'a mut AutounmaskOptions,
    pub(crate) explicit: &'a mut ExplicitFlags,
    pub(crate) binpkg: &'a mut CliBinpkgState,
    pub(crate) pretend: &'a mut bool,
    pub(crate) ask: &'a mut bool,
    pub(crate) tree: &'a mut bool,
    pub(crate) verbosity: &'a mut Verbosity,
    pub(crate) color: &'a mut ColorChoice,
}

fn parse_cli_bool(
    spec: &FlagSpec,
    is_short: bool,
    parser: &mut lexopt::Parser,
) -> Result<bool, lexopt::Error> {
    if is_short {
        return Ok(true);
    }
    match spec.value_kind {
        ValueKind::BoolYn => parse_yes_no(&parser.value()?, spec.long),
        ValueKind::OptBoolYn => opt_yes_no(parser, spec.long),
        _ => Ok(true),
    }
}

/// Parses and applies one bound CLI flag in `args_solver`.
pub(crate) fn apply_cli_binding(
    spec: &FlagSpec,
    binding: OptBinding,
    is_short: bool,
    parser: &mut lexopt::Parser,
    st: &mut CliApplyState<'_>,
) -> Result<(), lexopt::Error> {
    match binding {
        OptBinding::ReqBool(l) => {
            *(l.get_mut)(st.req) = parse_cli_bool(spec, is_short, parser)?;
            (l.mark)(st.explicit);
        }
        OptBinding::ReqOptBool(l) => {
            let on = parse_cli_bool(spec, is_short, parser)?;
            *(l.get_mut)(st.req) = Some(on);
            if spec.long == "autounmask-license" {
                st.autounmask.license = on;
            }
            (l.mark)(st.explicit);
        }
        OptBinding::AtomList(_, l) => {
            push_filter_atoms((l.get_mut)(st.req), parser.value()?, spec.long)?;
            (l.mark)(st.explicit);
        }
        OptBinding::Binpkg(bf) => {
            let on = parse_cli_bool(spec, is_short, parser)?;
            st.binpkg.apply(bf, on, st.explicit);
        }
        OptBinding::Deep => {
            (st.req.upgrade.deep, st.req.upgrade.deep_limit) = opt_deep(parser, !is_short)?;
            st.explicit.deep = true;
        }
        OptBinding::Select => {
            st.req.selection.oneshot = !opt_yes_no(parser, spec.long)?;
            st.explicit.oneshot = true;
        }
        OptBinding::RebuiltBinariesTimestamp => {
            st.req.binpkg.rebuilt_binaries_timestamp = Some(parser.value()?.parse()?);
            st.explicit.rebuilt_binaries_timestamp = true;
        }
        OptBinding::AutounmaskWrite => {
            st.autounmask.write = opt_yes_no(parser, spec.long)?;
            st.explicit.autounmask_write = true;
        }
        OptBinding::AutounmaskContinue => {
            st.autounmask.continue_mode = opt_autounmask_continue(parser)?;
            st.explicit.autounmask_continue = true;
        }
        OptBinding::AutounmaskOnly => {
            st.autounmask.only = opt_yes_no(parser, spec.long)?;
            st.explicit.autounmask_only = true;
        }
        OptBinding::KeepGoing => {
            st.exec.keep_going = opt_yes_no(parser, spec.long)?;
            st.explicit.keep_going = true;
        }
        OptBinding::Jobs => {
            st.exec.jobs = opt_jobs(parser)?;
            st.explicit.jobs = true;
        }
        OptBinding::LoadAverage => {
            st.exec.load_average = Some(parse_load_average(parser)?);
            st.explicit.load_average = true;
        }
        OptBinding::Ask => {
            *st.ask = parse_cli_bool(spec, is_short, parser)?;
            st.explicit.ask = true;
        }
        OptBinding::Yes => {
            *st.ask = false;
            st.explicit.ask = true;
        }
        OptBinding::Tree => {
            *st.tree = parse_cli_bool(spec, is_short, parser)?;
            st.explicit.tree = true;
        }
        OptBinding::Verbose => {
            *st.verbosity = if parse_cli_bool(spec, is_short, parser)? {
                Verbosity::Verbose
            } else {
                Verbosity::Normal
            };
            st.explicit.verbosity = true;
        }
        OptBinding::Quiet => {
            *st.verbosity = if parse_cli_bool(spec, is_short, parser)? {
                Verbosity::Quiet
            } else {
                Verbosity::Normal
            };
            st.explicit.verbosity = true;
        }
        OptBinding::Color => {
            *st.color = parse_color(&parser.value()?)?;
            st.explicit.color = true;
        }
        OptBinding::Pretend if st.mode != SolverMode::Resolve => {
            *st.pretend = true;
            st.explicit.dry_run = true;
        }
        OptBinding::Pretend => {}
        OptBinding::DryRun => {
            if st.mode == SolverMode::NativeFetch {
                *st.pretend = true;
            } else {
                st.exec.dry_run = true;
            }
            st.explicit.dry_run = true;
        }
    }
    Ok(())
}

/// Encodes one persisted `FlagSpec` into its Portage 3.0.83 `mtimedb["myopts"]`
/// JSON value (returning `None` when omitted).
pub(crate) fn encode_myopt(
    spec: &FlagSpec,
    binding: OptBinding,
    fmt: MyoptFormat,
    req: &ResolveRequest,
    exec: &ExecOptions,
    explicit: &ExplicitFlags,
) -> Option<Value> {
    let record_bool = |val: bool, was_explicit: bool| {
        if val {
            Some(Value::Bool(true))
        } else if was_explicit {
            Some(yn_val(false))
        } else {
            None
        }
    };
    match (binding, fmt) {
        (OptBinding::ReqBool(l), MyoptFormat::Bool) => {
            let val = *(l.get)(req) || (spec.long == "oneshot" && exec.oneshot);
            record_bool(val, (l.exp)(explicit))
        }
        (OptBinding::ReqBool(l), MyoptFormat::AlwaysYn) => Some(yn_val(*(l.get)(req))),
        (OptBinding::ReqOptBool(l), MyoptFormat::OptBoolPortage) => {
            (*(l.get)(req)).map(opt_bool_portage_val)
        }
        (OptBinding::ReqOptBool(l), MyoptFormat::OptYn) => (*(l.get)(req)).map(yn_val),
        (OptBinding::AtomList(_, l), MyoptFormat::AtomList) => {
            let atoms = (l.get)(req);
            (!atoms.is_empty())
                .then(|| Value::Array(atoms.iter().cloned().map(Value::String).collect()))
        }
        (OptBinding::Deep, MyoptFormat::Deep) => {
            if req.upgrade.deep {
                Some(
                    req.upgrade
                        .deep_limit
                        .map_or(Value::Bool(true), Value::from),
                )
            } else if explicit.deep {
                Some(yn_val(false))
            } else {
                None
            }
        }
        (OptBinding::RebuiltBinariesTimestamp, MyoptFormat::OptU64) => {
            req.binpkg.rebuilt_binaries_timestamp.map(Value::from)
        }
        (OptBinding::Binpkg(BinpkgFlag::Usepkg), MyoptFormat::Bool) => {
            record_bool(req.binpkg.usepkg, explicit.usepkg)
        }
        (OptBinding::Binpkg(BinpkgFlag::Getbinpkg), MyoptFormat::Bool) => record_bool(
            req.binpkg.getbinpkg,
            explicit.getbinpkg || req.binpkg.no_getbinpkg,
        ),
        (OptBinding::Binpkg(BinpkgFlag::Usepkgonly), MyoptFormat::Bool) => {
            record_bool(req.binpkg.usepkgonly, explicit.usepkgonly)
        }
        (OptBinding::Binpkg(BinpkgFlag::Getbinpkgonly), MyoptFormat::Bool) => record_bool(
            req.binpkg.usepkgonly && req.binpkg.getbinpkg,
            explicit.getbinpkgonly,
        ),
        (OptBinding::KeepGoing, MyoptFormat::Bool) => {
            record_bool(exec.keep_going, explicit.keep_going)
        }
        _ => None,
    }
}

/// Restores one non-ephemeral `mtimedb["myopts"]` entry onto `req`/`exec` where
/// `!explicit.*`.
pub(crate) fn restore_myopt(
    binding: OptBinding,
    val: &Value,
    req: &mut ResolveRequest,
    exec: &mut ExecOptions,
    explicit: &ExplicitFlags,
    locks: BinpkgLocks,
) {
    match binding {
        OptBinding::ReqBool(l) if !(l.exp)(explicit) => {
            if let Some(b) = parse_json_bool(val) {
                *(l.get_mut)(req) = b;
            }
        }
        OptBinding::ReqOptBool(l) if !(l.exp)(explicit) => {
            if let Some(b) = parse_json_bool(val) {
                *(l.get_mut)(req) = Some(b);
            }
        }
        OptBinding::AtomList(_, l) if !(l.exp)(explicit) => {
            *(l.get_mut)(req) = parse_json_atoms(val);
        }
        OptBinding::Binpkg(bf) => {
            if let Some(on) = parse_json_bool(val) {
                apply_inherited_binpkg(bf, on, req, explicit, locks);
            }
        }
        OptBinding::Deep if !explicit.deep => {
            if let Some(n) = val.as_u64().and_then(|n| usize::try_from(n).ok()) {
                req.upgrade.deep = n > 0;
                req.upgrade.deep_limit = (n > 0).then_some(n);
            } else if let Some(b) = parse_json_bool(val) {
                req.upgrade.deep = b;
                req.upgrade.deep_limit = None;
            }
        }
        OptBinding::Select if !explicit.oneshot => {
            if let Some(b) = parse_json_bool(val) {
                req.selection.oneshot = !b;
            }
        }
        OptBinding::RebuiltBinariesTimestamp if !explicit.rebuilt_binaries_timestamp => {
            req.binpkg.rebuilt_binaries_timestamp = val.as_u64();
        }
        OptBinding::KeepGoing if !explicit.keep_going => {
            if let Some(b) = parse_json_bool(val) {
                exec.keep_going = b;
            }
        }
        _ => {}
    }
}

pub(crate) fn parse_bool_str(val: &str) -> Option<bool> {
    match val {
        "y" | "yes" | "true" | "1" => Some(true),
        "n" | "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

pub(crate) fn parse_autounmask_continue_str(val: &str) -> Option<AutounmaskContinue> {
    match val {
        "y" | "yes" | "true" | "1" => Some(AutounmaskContinue::Yes),
        "n" | "no" | "false" | "0" => Some(AutounmaskContinue::No),
        "auto" => Some(AutounmaskContinue::Auto),
        _ => None,
    }
}

pub(crate) fn parse_json_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::String(s) => parse_bool_str(s),
        _ => None,
    }
}

fn parse_json_atoms(val: &Value) -> Vec<String> {
    match val {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split_ascii_whitespace())
            .map(str::to_owned)
            .collect(),
        Value::String(s) => s.split_ascii_whitespace().map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

fn yn_val(b: bool) -> Value {
    Value::String(if b { "y" } else { "n" }.to_owned())
}

fn opt_bool_portage_val(b: bool) -> Value {
    if b {
        Value::Bool(true)
    } else {
        Value::String("n".to_owned())
    }
}
