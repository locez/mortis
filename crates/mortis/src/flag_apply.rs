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

/// Repeatable atom filter list flags on [`mortis_plan::SelectionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomListFlag {
    Exclude,
    UsepkgExclude,
    UsepkgInclude,
    GetbinpkgExclude,
    GetbinpkgInclude,
    BuildpkgExclude,
}

impl AtomListFlag {
    /// Total number of repeatable atom filter lists.
    pub(crate) const COUNT: usize = 6;

    /// Zero-based slot index into `[Vec<String>; Self::COUNT]`.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Exclude => 0,
            Self::UsepkgExclude => 1,
            Self::UsepkgInclude => 2,
            Self::GetbinpkgExclude => 3,
            Self::GetbinpkgInclude => 4,
            Self::BuildpkgExclude => 5,
        }
    }
}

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
    AtomList(AtomListFlag, FieldLens<Vec<String>>),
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

/// Modern Portage `mtimedb["resume"]["myopts"]` encoding format.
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

/// Unified 4-flag binary-package accumulator shared across CLI parsing
/// (`args_solver`), `EMERGE_DEFAULT_OPTS` (`default_opts`), and
/// `mtimedb["resume"]["myopts"]` restoration (`resume_opts`) (PAR-12 & H5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BinpkgState {
    usepkg: Option<bool>,
    getbinpkg: Option<bool>,
    usepkgonly: Option<bool>,
    getbinpkgonly: Option<bool>,
}

impl BinpkgState {
    /// Applies one ordered binpkg flag token (CLI or `EMERGE_DEFAULT_OPTS`).
    pub(crate) fn apply(&mut self, flag: BinpkgFlag, on: bool) {
        match flag {
            BinpkgFlag::Usepkg => {
                self.usepkg = Some(on);
                if !on {
                    if self.getbinpkg == Some(true) {
                        self.getbinpkg = None;
                    }
                    if self.usepkgonly == Some(true) {
                        self.usepkgonly = None;
                    }
                    if self.getbinpkgonly == Some(true) {
                        self.getbinpkgonly = None;
                    }
                }
            }
            BinpkgFlag::Getbinpkg => {
                self.getbinpkg = Some(on);
                if !on && self.getbinpkgonly == Some(true) {
                    self.getbinpkgonly = None;
                }
            }
            BinpkgFlag::Usepkgonly => self.usepkgonly = Some(on),
            BinpkgFlag::Getbinpkgonly => self.getbinpkgonly = Some(on),
        }
    }

    /// Applies one CLI binpkg flag token and marks its explicit-override bit.
    pub(crate) fn apply_cli(&mut self, flag: BinpkgFlag, on: bool, explicit: &mut ExplicitFlags) {
        self.apply(flag, on);
        match flag {
            BinpkgFlag::Usepkg => explicit.usepkg = true,
            BinpkgFlag::Getbinpkg => explicit.getbinpkg = true,
            BinpkgFlag::Usepkgonly => explicit.usepkgonly = true,
            BinpkgFlag::Getbinpkgonly => explicit.getbinpkgonly = true,
        }
    }

    /// Records one unordered `mtimedb["resume"]["myopts"]` flag entry without
    /// order-dependent cross-flag clearing.
    pub(crate) fn set_raw(&mut self, flag: BinpkgFlag, on: bool) {
        match flag {
            BinpkgFlag::Usepkg => self.usepkg = Some(on),
            BinpkgFlag::Getbinpkg => self.getbinpkg = Some(on),
            BinpkgFlag::Usepkgonly => self.usepkgonly = Some(on),
            BinpkgFlag::Getbinpkgonly => self.getbinpkgonly = Some(on),
        }
    }

    pub(crate) const fn any_set(self) -> bool {
        self.usepkg.is_some()
            || self.getbinpkg.is_some()
            || self.usepkgonly.is_some()
            || self.getbinpkgonly.is_some()
    }

    /// Overlays a higher-precedence layer (`higher`) onto `self`, applying
    /// negations before positive overrides so e.g. `--usepkg=n -g` clears
    /// lower `-K`/`-G` and enables `-g`, while `--getbinpkgonly=n` preserves
    /// independent lower `-g`/`-K`.
    pub(crate) fn overlay(&mut self, higher: Self) {
        let entries = [
            (BinpkgFlag::Usepkg, higher.usepkg),
            (BinpkgFlag::Getbinpkg, higher.getbinpkg),
            (BinpkgFlag::Usepkgonly, higher.usepkgonly),
            (BinpkgFlag::Getbinpkgonly, higher.getbinpkgonly),
        ];
        for (flag, val) in entries {
            if val == Some(false) {
                self.apply(flag, false);
            }
        }
        for (flag, val) in entries {
            if val == Some(true) {
                self.apply(flag, true);
            }
        }
    }

    /// Derives a fallback CLI [`BinpkgState`] from `(req, explicit)` when
    /// `explicit.binpkg_cli` was not populated by `args_solver`.
    pub(crate) fn from_explicit_fallback(req: &ResolveRequest, explicit: &ExplicitFlags) -> Self {
        Self {
            usepkg: explicit.usepkg.then_some(req.binpkg.usepkg),
            getbinpkg: explicit.getbinpkg.then_some(req.binpkg.getbinpkg),
            usepkgonly: explicit.usepkgonly.then_some(req.binpkg.usepkgonly),
            getbinpkgonly: explicit
                .getbinpkgonly
                .then_some(req.binpkg.getbinpkg && req.binpkg.usepkgonly),
        }
    }

    /// Derives final `req.binpkg` fields from the accumulated 4-flag state.
    pub(crate) fn finalize(self, req: &mut ResolveRequest) {
        let g_only = self.getbinpkgonly == Some(true);
        req.binpkg.getbinpkg = self.getbinpkg == Some(true) || g_only;
        req.binpkg.usepkgonly = self.usepkgonly == Some(true) || g_only;
        req.binpkg.usepkg =
            self.usepkg == Some(true) || req.binpkg.getbinpkg || req.binpkg.usepkgonly;
        req.binpkg.no_getbinpkg = self.getbinpkg == Some(false) && !req.binpkg.getbinpkg;
    }
}

/// Mutable state view passed into [`apply_cli_binding`] by `args_solver`.
pub(crate) struct CliApplyState<'a> {
    pub(crate) mode: SolverMode,
    pub(crate) req: &'a mut ResolveRequest,
    pub(crate) exec: &'a mut ExecOptions,
    pub(crate) autounmask: &'a mut AutounmaskOptions,
    pub(crate) explicit: &'a mut ExplicitFlags,
    pub(crate) binpkg: &'a mut BinpkgState,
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
            st.binpkg.apply_cli(bf, on, st.explicit);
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

/// Encodes one persisted `FlagSpec` into its modern Portage `mtimedb["myopts"]`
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
        (_, fmt) => {
            debug_assert!(
                false,
                "encode_myopt called with invalid (OptBinding, MyoptFormat) pair for --{} ({fmt:?})",
                spec.long
            );
            None
        }
    }
}

/// Restores one non-ephemeral `mtimedb["myopts"]` entry onto `req`/`exec` where
/// `!explicit.*`, collecting binpkg entries into `saved_binpkg` for unified
/// 4-flag derivation after all keys are read.
pub(crate) fn restore_myopt(
    binding: OptBinding,
    val: &Value,
    req: &mut ResolveRequest,
    exec: &mut ExecOptions,
    explicit: &ExplicitFlags,
    saved_binpkg: &mut BinpkgState,
) {
    match binding {
        OptBinding::ReqBool(l) => {
            if !(l.exp)(explicit)
                && let Some(b) = parse_json_bool(val)
            {
                *(l.get_mut)(req) = b;
            }
        }
        OptBinding::ReqOptBool(l) => {
            if !(l.exp)(explicit)
                && let Some(b) = parse_json_bool(val)
            {
                *(l.get_mut)(req) = Some(b);
            }
        }
        OptBinding::AtomList(_, l) => {
            if !(l.exp)(explicit) {
                *(l.get_mut)(req) = parse_json_atoms(val);
            }
        }
        OptBinding::Binpkg(bf) => {
            if let Some(on) = parse_json_bool(val) {
                saved_binpkg.set_raw(bf, on);
            }
        }
        OptBinding::Deep => {
            if !explicit.deep {
                if let Some(n) = val.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    req.upgrade.deep = n > 0;
                    req.upgrade.deep_limit = (n > 0).then_some(n);
                } else if let Some(b) = parse_json_bool(val) {
                    req.upgrade.deep = b;
                    req.upgrade.deep_limit = None;
                }
            }
        }
        OptBinding::Select => {
            if !explicit.oneshot
                && let Some(b) = parse_json_bool(val)
            {
                req.selection.oneshot = !b;
            }
        }
        OptBinding::RebuiltBinariesTimestamp => {
            if !explicit.rebuilt_binaries_timestamp {
                req.binpkg.rebuilt_binaries_timestamp = val.as_u64();
            }
        }
        OptBinding::KeepGoing => {
            if !explicit.keep_going
                && let Some(b) = parse_json_bool(val)
            {
                exec.keep_going = b;
            }
        }
        OptBinding::AutounmaskWrite
        | OptBinding::AutounmaskContinue
        | OptBinding::AutounmaskOnly
        | OptBinding::Jobs
        | OptBinding::LoadAverage
        | OptBinding::Ask
        | OptBinding::Yes
        | OptBinding::Tree
        | OptBinding::Verbose
        | OptBinding::Quiet
        | OptBinding::Color
        | OptBinding::Pretend
        | OptBinding::DryRun => {
            debug_assert!(false, "restore_myopt called with non-restorable OptBinding");
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flag_spec::{FLAGS, SOLVER, find_resume_opt};

    fn check_rt_full(
        spec: &FlagSpec,
        binding: OptBinding,
        fmt: MyoptFormat,
        src: (&ResolveRequest, &ExecOptions, &ExplicitFlags),
        expected: Value,
        (mut dst_req, mut dst_exec): (ResolveRequest, ExecOptions),
    ) {
        let (req, exec, exp) = src;
        assert_eq!(
            encode_myopt(spec, binding, fmt, req, exec, exp).as_ref(),
            Some(&expected),
            "--{} encode mismatch",
            spec.long
        );
        let empty = ExplicitFlags::default();
        let mut saved_binpkg = BinpkgState::default();
        restore_myopt(
            binding,
            &expected,
            &mut dst_req,
            &mut dst_exec,
            &empty,
            &mut saved_binpkg,
        );
        if saved_binpkg.any_set() {
            saved_binpkg.finalize(&mut dst_req);
        }
        assert_eq!(dst_req, *req, "--{} restore req mismatch", spec.long);
        assert_eq!(
            dst_exec.keep_going, exec.keep_going,
            "--{} restore keep_going mismatch",
            spec.long
        );
    }

    fn restore_expect_noop(binding: OptBinding, val: &Value, exp: &ExplicitFlags) {
        let (mut req, mut exec) = (ResolveRequest::default(), ExecOptions::default());
        let mut saved_binpkg = BinpkgState::default();
        restore_myopt(binding, val, &mut req, &mut exec, exp, &mut saved_binpkg);
        if saved_binpkg.any_set() {
            let cli = exp
                .binpkg_cli
                .unwrap_or_else(|| BinpkgState::from_explicit_fallback(&req, exp));
            saved_binpkg.overlay(cli);
            saved_binpkg.finalize(&mut req);
        }
        assert_eq!(req, ResolveRequest::default());
        assert!(!exec.keep_going);
    }

    #[test]
    fn flags_table_bindings_myopt_formats_and_atom_list_indices_are_consistent() {
        let mut atom_slots: [Option<&'static str>; AtomListFlag::COUNT] =
            [None; AtomListFlag::COUNT];
        let (mut persisted, mut restore_only) = (0usize, 0usize);
        let (def_req, def_exec, def_exp) = (
            ResolveRequest::default(),
            ExecOptions::default(),
            ExplicitFlags::default(),
        );

        for spec in FLAGS {
            if let Some(OptBinding::AtomList(slot, _)) = spec.binding {
                let idx = slot.index();
                assert!(idx < AtomListFlag::COUNT, "--{} index {idx} OOB", spec.long);
                assert!(
                    atom_slots[idx].is_none(),
                    "duplicate AtomListFlag index {idx}: --{} and --{}",
                    atom_slots[idx].unwrap(),
                    spec.long
                );
                atom_slots[idx] = Some(spec.long);
                assert_eq!(spec.resume, ResumePolicy::Persist(MyoptFormat::AtomList));
            }

            let key = format!("--{}", spec.long);
            match spec.resume {
                ResumePolicy::Unmanaged | ResumePolicy::Ephemeral => {}
                ResumePolicy::RestoreOnly => {
                    restore_only += 1;
                    let binding = spec.binding.expect("RestoreOnly must have binding");
                    assert_ne!(spec.scopes & SOLVER, 0);
                    assert_eq!(find_resume_opt(&key).map(|f| f.long), Some(spec.long));
                    assert!(matches!(binding, OptBinding::Select));

                    let (mut req, mut exec) = (ResolveRequest::default(), ExecOptions::default());
                    let mut saved_binpkg = BinpkgState::default();
                    restore_myopt(
                        binding,
                        &yn_val(false),
                        &mut req,
                        &mut exec,
                        &def_exp,
                        &mut saved_binpkg,
                    );
                    assert!(req.selection.oneshot);
                    restore_myopt(
                        binding,
                        &yn_val(true),
                        &mut req,
                        &mut exec,
                        &def_exp,
                        &mut saved_binpkg,
                    );
                    assert!(!req.selection.oneshot);
                    let exp = ExplicitFlags {
                        oneshot: true,
                        ..Default::default()
                    };
                    restore_expect_noop(binding, &yn_val(false), &exp);
                }
                ResumePolicy::Persist(fmt) => {
                    persisted += 1;
                    let binding = spec
                        .binding
                        .unwrap_or_else(|| panic!("Persist --{} missing binding", spec.long));
                    assert_ne!(spec.scopes & SOLVER, 0);
                    assert_eq!(find_resume_opt(&key).map(|f| f.long), Some(spec.long));
                    let rt = |req: &ResolveRequest, expected: Value| {
                        check_rt_full(
                            spec,
                            binding,
                            fmt,
                            (req, &def_exec, &def_exp),
                            expected,
                            (ResolveRequest::default(), ExecOptions::default()),
                        );
                    };

                    match (binding, fmt) {
                        (OptBinding::ReqBool(l), MyoptFormat::Bool) => {
                            let mut req = ResolveRequest::default();
                            *(l.get_mut)(&mut req) = true;
                            rt(&req, Value::Bool(true));
                            let mut exp = ExplicitFlags::default();
                            (l.mark)(&mut exp);
                            check_rt_full(
                                spec,
                                binding,
                                fmt,
                                (&def_req, &def_exec, &exp),
                                yn_val(false),
                                (req, ExecOptions::default()),
                            );
                            restore_expect_noop(binding, &Value::Bool(true), &exp);
                        }
                        (OptBinding::ReqBool(l), MyoptFormat::AlwaysYn) => {
                            let (mut off, mut on) =
                                (ResolveRequest::default(), ResolveRequest::default());
                            *(l.get_mut)(&mut off) = false;
                            *(l.get_mut)(&mut on) = true;
                            rt(&off, yn_val(false));
                            check_rt_full(
                                spec,
                                binding,
                                fmt,
                                (&on, &def_exec, &def_exp),
                                yn_val(true),
                                (off, ExecOptions::default()),
                            );
                        }
                        (
                            OptBinding::ReqOptBool(l),
                            MyoptFormat::OptBoolPortage | MyoptFormat::OptYn,
                        ) => {
                            let on_val = if fmt == MyoptFormat::OptBoolPortage {
                                Value::Bool(true)
                            } else {
                                yn_val(true)
                            };
                            for (b, expected) in [(true, on_val), (false, yn_val(false))] {
                                let mut req = ResolveRequest::default();
                                *(l.get_mut)(&mut req) = Some(b);
                                rt(&req, expected);
                            }
                            let mut exp = ExplicitFlags::default();
                            (l.mark)(&mut exp);
                            restore_expect_noop(binding, &yn_val(true), &exp);
                        }
                        (OptBinding::AtomList(_, l), MyoptFormat::AtomList) => {
                            let mut req = ResolveRequest::default();
                            *(l.get_mut)(&mut req) =
                                vec!["dev-libs/foo".into(), "app-misc/bar".into()];
                            rt(&req, serde_json::json!(["dev-libs/foo", "app-misc/bar"]));
                        }
                        (OptBinding::Deep, MyoptFormat::Deep) => {
                            let mut finite = ResolveRequest::default();
                            (finite.upgrade.deep, finite.upgrade.deep_limit) = (true, Some(3));
                            rt(&finite, Value::from(3usize));
                            let mut unlim = ResolveRequest::default();
                            unlim.upgrade.deep = true;
                            rt(&unlim, Value::Bool(true));
                            let exp = ExplicitFlags {
                                deep: true,
                                ..Default::default()
                            };
                            check_rt_full(
                                spec,
                                binding,
                                fmt,
                                (&def_req, &def_exec, &exp),
                                yn_val(false),
                                (finite, ExecOptions::default()),
                            );
                            restore_expect_noop(binding, &Value::from(3usize), &exp);
                        }
                        (OptBinding::RebuiltBinariesTimestamp, MyoptFormat::OptU64) => {
                            let mut req = ResolveRequest::default();
                            req.binpkg.rebuilt_binaries_timestamp = Some(1_700_000_000);
                            rt(&req, Value::from(1_700_000_000u64));
                        }
                        (OptBinding::Binpkg(bf), MyoptFormat::Bool) => {
                            let mut req = ResolveRequest::default();
                            req.binpkg.usepkg = true;
                            match bf {
                                BinpkgFlag::Usepkg => {}
                                BinpkgFlag::Getbinpkg => req.binpkg.getbinpkg = true,
                                BinpkgFlag::Usepkgonly => req.binpkg.usepkgonly = true,
                                BinpkgFlag::Getbinpkgonly => {
                                    (req.binpkg.getbinpkg, req.binpkg.usepkgonly) = (true, true);
                                }
                            }
                            rt(&req, Value::Bool(true));
                        }
                        (OptBinding::KeepGoing, MyoptFormat::Bool) => {
                            let exec_on = ExecOptions {
                                keep_going: true,
                                ..ExecOptions::default()
                            };
                            check_rt_full(
                                spec,
                                binding,
                                fmt,
                                (&def_req, &exec_on, &def_exp),
                                Value::Bool(true),
                                (ResolveRequest::default(), ExecOptions::default()),
                            );
                            let exp = ExplicitFlags {
                                keep_going: true,
                                ..Default::default()
                            };
                            check_rt_full(
                                spec,
                                binding,
                                fmt,
                                (&def_req, &def_exec, &exp),
                                yn_val(false),
                                (ResolveRequest::default(), exec_on),
                            );
                            restore_expect_noop(binding, &Value::Bool(true), &exp);
                        }
                        _ => panic!(
                            "invalid (OptBinding, MyoptFormat) pair on --{} ({fmt:?})",
                            spec.long
                        ),
                    }
                }
            }
        }

        for (idx, owner) in atom_slots.iter().enumerate() {
            assert!(owner.is_some(), "AtomListFlag index {idx} unused in FLAGS");
        }
        assert!(
            persisted >= 30,
            "expected >= 30 persisted flags, got {persisted}"
        );
        assert_eq!(restore_only, 1);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "encode_myopt called with invalid")]
    fn encode_myopt_panics_on_mismatched_pair_in_debug() {
        let spec = FLAGS.iter().find(|f| f.long == "jobs").unwrap();
        let _ = encode_myopt(
            spec,
            OptBinding::Jobs,
            MyoptFormat::Bool,
            &ResolveRequest::default(),
            &ExecOptions::default(),
            &ExplicitFlags::default(),
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "restore_myopt called with non-restorable")]
    fn restore_myopt_panics_on_non_restorable_binding_in_debug() {
        let (mut req, mut exec, exp) = (
            ResolveRequest::default(),
            ExecOptions::default(),
            ExplicitFlags::default(),
        );
        let mut saved_binpkg = BinpkgState::default();
        restore_myopt(
            OptBinding::Ask,
            &Value::Bool(true),
            &mut req,
            &mut exec,
            &exp,
            &mut saved_binpkg,
        );
    }
}
