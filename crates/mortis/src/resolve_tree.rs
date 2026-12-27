//! Portage-style indented dependency tree renderer for [`ResolvePlan`]
//! (`-t` / `--tree` across `resolve`, `weave`, `upgrade`, `--dry-run`, and
//! interactive `--ask` `t`/`v` toggles).
//!
//! Reuses [`crate::resolve_out`] badge, identity, USE-flag, blocker, notice,
//! totals, and timing formatters directly so flat and tree views share a
//! single source of truth.

use std::collections::HashSet;

use mortis_plan::{DepEdgeKind, ResolvePlan};

use crate::args::Verbosity;
use crate::output::Style;
use crate::resolve_out::{
    self, ExpandLayout, action_badge, action_kind_tag, format_action_identity, format_action_tail,
};

/// Formats a resolved plan as a Portage-style indented dependency tree
/// (including warnings, blockers, notices, totals, and timing).
pub(crate) fn format_plan_tree(plan: &ResolvePlan, verbosity: Verbosity, style: Style) -> String {
    resolve_out::format_plan_inner(plan, None, verbosity, true, style)
}

/// Appends the indented action dependency tree for `plan.actions` onto `buf`.
///
/// Roots are top-level actions not referenced as a dependency of any other
/// planned action (`in_world` targets first), followed by any remaining
/// unvisited actions (for example disconnected dependency cycles) so no
/// planned action is ever omitted.
pub(crate) fn write_action_tree(
    buf: &mut String,
    plan: &ResolvePlan,
    expand: &ExpandLayout,
    barrier_keys: &HashSet<(&str, u8)>,
    verbosity: Verbosity,
    style: Style,
) {
    let n = plan.actions.len();
    if n == 0 {
        return;
    }

    let mut has_parent = vec![false; n];
    for (src, action) in plan.actions.iter().enumerate() {
        for dep in &action.deps {
            if dep.target_index < n && dep.target_index != src {
                has_parent[dep.target_index] = true;
            }
        }
    }

    let mut roots: Vec<usize> = (0..n).filter(|&i| !has_parent[i]).collect();
    roots.sort_by_key(|&i| (!plan.actions[i].in_world, i));

    let ctx = TreeRenderCtx {
        plan,
        expand,
        barrier_keys,
        verbosity,
        style,
    };
    let mut expanded = HashSet::with_capacity(n);

    for root in roots {
        let mut ancestors = HashSet::new();
        render_tree_node(
            &ctx,
            root,
            "",
            None,
            true,
            true,
            &mut ancestors,
            &mut expanded,
            buf,
        );
    }

    // Ensure isolated cycles (every member has an incoming edge) still render.
    if expanded.len() < n {
        let mut remaining: Vec<usize> = (0..n).filter(|i| !expanded.contains(i)).collect();
        remaining.sort_by_key(|&i| (!plan.actions[i].in_world, i));
        for idx in remaining {
            if expanded.contains(&idx) {
                continue;
            }
            let mut ancestors = HashSet::new();
            render_tree_node(
                &ctx,
                idx,
                "",
                None,
                true,
                true,
                &mut ancestors,
                &mut expanded,
                buf,
            );
        }
    }
}

struct TreeRenderCtx<'a> {
    plan: &'a ResolvePlan,
    expand: &'a ExpandLayout,
    barrier_keys: &'a HashSet<(&'a str, u8)>,
    verbosity: Verbosity,
    style: Style,
}

fn dep_kind_label(kind: DepEdgeKind) -> &'static str {
    match kind {
        DepEdgeKind::Bdepend => "BDEPEND",
        DepEdgeKind::Depend => "DEPEND",
        DepEdgeKind::Idepend => "IDEPEND",
        DepEdgeKind::Rdepend => "RDEPEND",
        DepEdgeKind::Pdepend => "PDEPEND",
        DepEdgeKind::HardBlocker => "HARD-BLOCKER",
        DepEdgeKind::SoftBlocker => "SOFT-BLOCKER",
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    ctx: &TreeRenderCtx<'_>,
    idx: usize,
    prefix: &str,
    edge_kind: Option<DepEdgeKind>,
    is_root: bool,
    is_last: bool,
    ancestors: &mut HashSet<usize>,
    expanded: &mut HashSet<usize>,
    out: &mut String,
) {
    let action = &ctx.plan.actions[idx];
    let style = ctx.style;
    let badge = action_badge(action, style);
    let branch = if is_root {
        String::new()
    } else if is_last {
        style.paint("2", "└─ ")
    } else {
        style.paint("2", "├─ ")
    };
    let identity = format_action_identity(action, style);
    let kind_suffix = if ctx.verbosity == Verbosity::Quiet {
        String::new()
    } else {
        edge_kind
            .map(|k| format!(" {}", style.paint("2", &format!("({})", dep_kind_label(k)))))
            .unwrap_or_default()
    };

    let in_cycle = !ancestors.insert(idx);
    let already = !in_cycle && !expanded.insert(idx);

    if in_cycle || already {
        let marker = if in_cycle {
            style.paint("33;1", "[cycle]")
        } else {
            style.paint("2", "[already shown]")
        };
        out.push_str(&format!(
            "{badge} {prefix}{branch}{identity}{kind_suffix} {marker}\n"
        ));
        if !in_cycle {
            ancestors.remove(&idx);
        }
        return;
    }

    let is_barrier = ctx
        .barrier_keys
        .contains(&(action.cpv.as_str(), action_kind_tag(action.kind)));
    let tail = format_action_tail(action, ctx.expand, is_barrier, ctx.verbosity, style);
    out.push_str(&format!(
        "{badge} {prefix}{branch}{identity}{kind_suffix}{tail}\n"
    ));

    // Deduplicate multiple edge classes pointing to the same child action.
    let mut children: Vec<(usize, DepEdgeKind)> = Vec::new();
    let mut seen_child: HashSet<usize> = HashSet::new();
    for dep in &action.deps {
        if dep.target_index >= ctx.plan.actions.len() || dep.target_index == idx {
            continue;
        }
        if seen_child.insert(dep.target_index) {
            children.push((dep.target_index, dep.kind));
        }
    }

    let child_prefix = if is_root {
        String::new()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}{}", style.paint("2", "│  "))
    };
    let len = children.len();
    for (pos, (child_idx, kind)) in children.into_iter().enumerate() {
        render_tree_node(
            ctx,
            child_idx,
            &child_prefix,
            Some(kind),
            false,
            pos + 1 == len,
            ancestors,
            expanded,
            out,
        );
    }
    ancestors.remove(&idx);
}
