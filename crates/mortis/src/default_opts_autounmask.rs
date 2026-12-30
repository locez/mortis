//! `--autounmask*` option inheritance from `EMERGE_DEFAULT_OPTS`.

use crate::hook_exec::AutounmaskContinue;

use super::{ApplyTargets, ExplicitFlags, next_opt_bool, parse_autounmask_continue};

/// Parses and applies all standard Portage `--autounmask*` flags from
/// `EMERGE_DEFAULT_OPTS`, returning `true` if `name` was handled.
pub(super) fn apply_autounmask_long(
    name: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    dst: &mut ApplyTargets<'_>,
    explicit: &ExplicitFlags,
) -> bool {
    match name {
        "autounmask" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask
            {
                dst.req.autounmask.enabled = Some(on);
                dst.autounmask_disabled = !on;
                if !on
                    && !explicit.autounmask_write
                    && let Some(au) = dst.autounmask.as_deref_mut()
                {
                    au.write = false;
                }
            }
        }
        "autounmask-write" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(au) = dst.autounmask.as_deref_mut()
                && !explicit.autounmask_write
            {
                au.write = on;
            }
        }
        "autounmask-continue" => {
            let parsed = if let Some(raw) = inline {
                parse_autounmask_continue(raw)
            } else if let Some(next) = tokens.get(*idx)
                && !next.starts_with('-')
                && let Some(mode) = parse_autounmask_continue(next)
            {
                *idx += 1;
                Some(mode)
            } else {
                Some(AutounmaskContinue::Yes)
            };
            if let (Some(au), Some(mode)) = (dst.autounmask.as_deref_mut(), parsed)
                && !explicit.autounmask_continue
            {
                au.continue_mode = mode;
            }
        }
        "autounmask-license" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_license
            {
                dst.req.autounmask.allow_license = Some(on);
                dst.req.autounmask_license = Some(on);
                if let Some(au) = dst.autounmask.as_deref_mut() {
                    au.license = on;
                }
            }
        }
        "autounmask-keep-masks" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_keep_masks
            {
                dst.req.autounmask.keep_masks = Some(on);
            }
        }
        "autounmask-keep-keywords" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_keep_keywords
            {
                dst.req.autounmask.keep_keywords = Some(on);
            }
        }
        "autounmask-use" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_use
            {
                dst.req.autounmask.allow_use = Some(on);
            }
        }
        "autounmask-backtrack" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_backtrack
            {
                dst.req.autounmask.backtrack = Some(on);
            }
        }
        "autounmask-unrestricted-atoms" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.autounmask_unrestricted_atoms
            {
                dst.req.autounmask.unrestricted_atoms = Some(on);
            }
        }
        "autounmask-only" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(au) = dst.autounmask.as_deref_mut()
                && !explicit.autounmask_only
            {
                au.only = on;
            }
        }
        _ => return false,
    }
    true
}
