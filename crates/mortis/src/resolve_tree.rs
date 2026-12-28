//! Portage-style indented dependency tree renderer for [`ResolvePlan`]
//! (`-t` / `--tree` across `resolve`, `weave`, `upgrade`, `--dry-run`, and
//! interactive `--ask` `t`/`v` toggles).
//!
//! Reuses [`crate::resolve_out`] badge, identity, USE-flag, blocker, notice,
//! totals, and timing formatters directly so flat and tree views share a
//! single source of truth, and renders unchanged installed VDB context parent
//! chains (`plan.nomerge_nodes`) with Portage-aligned `[nomerge     ]` badges
//! and `(KIND; VDB only)` annotations for stale `--dynamic-deps=n` edges.

use std::collections::HashSet;

use mortis_plan::{DepEdgeKind, NomergeNode, NomergeTarget, ResolvePlan};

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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum TreeNode {
    Action(usize),
    Nomerge(usize),
}

#[derive(Clone, Copy)]
struct EdgeMeta {
    kind: DepEdgeKind,
    vdb_only: bool,
}

/// Appends the indented action dependency tree for `plan.actions` (plus any
/// bridging `[nomerge     ]` VDB parent chains in `plan.nomerge_nodes`) onto
/// `buf`.
///
/// Roots are top-level actions not referenced by any other action or nomerge
/// parent plus top-level bridging nomerge roots (`in_world` roots first),
/// followed by any remaining unvisited actions (for example disconnected
/// dependency cycles) so no planned action is ever omitted.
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
    let m = plan.nomerge_nodes.len();

    let mut has_action_parent = vec![false; n];
    for (src, action) in plan.actions.iter().enumerate() {
        for dep in &action.deps {
            if dep.target_index < n && dep.target_index != src {
                has_action_parent[dep.target_index] = true;
            }
        }
    }

    let mut has_nomerge_parent = vec![false; m];
    let mut action_pulled_by_nomerge = vec![false; n];
    for (src, node) in plan.nomerge_nodes.iter().enumerate() {
        for dep in &node.deps {
            match dep.target {
                NomergeTarget::Action(idx) if idx < n => {
                    action_pulled_by_nomerge[idx] = true;
                }
                NomergeTarget::Nomerge(idx) if idx < m && idx != src => {
                    has_nomerge_parent[idx] = true;
                }
                NomergeTarget::Action(_) | NomergeTarget::Nomerge(_) => {}
            }
        }
    }

    let mut roots: Vec<TreeNode> = (0..n)
        .filter(|&i| !has_action_parent[i] && !action_pulled_by_nomerge[i])
        .map(TreeNode::Action)
        .chain(
            (0..m)
                .filter(|&j| !has_nomerge_parent[j])
                .map(TreeNode::Nomerge),
        )
        .collect();
    roots.sort_by_key(|&node| match node {
        TreeNode::Action(i) => (!plan.actions[i].in_world, 0u8, i),
        TreeNode::Nomerge(j) => (!plan.nomerge_nodes[j].in_world, 1u8, j),
    });

    let ctx = TreeRenderCtx {
        plan,
        expand,
        barrier_keys,
        verbosity,
        style,
    };
    let mut expanded: HashSet<TreeNode> = HashSet::with_capacity(n + m);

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

    // Ensure every planned action renders at least once (e.g. isolated cycles).
    let mut remaining: Vec<usize> = (0..n)
        .filter(|&i| !expanded.contains(&TreeNode::Action(i)))
        .collect();
    remaining.sort_by_key(|&i| (!plan.actions[i].in_world, i));
    for idx in remaining {
        if expanded.contains(&TreeNode::Action(idx)) {
            continue;
        }
        let mut ancestors = HashSet::new();
        render_tree_node(
            &ctx,
            TreeNode::Action(idx),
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

fn nomerge_badge(style: Style) -> String {
    format!("[{}]", style.paint("36", "nomerge     "))
}

fn format_nomerge_identity(node: &NomergeNode, style: Style) -> String {
    let color = if node.in_system {
        "36;1"
    } else if node.in_world {
        "32;1"
    } else {
        "2"
    };
    let mut line = style.paint(color, &node.cpv);
    if !node.slot.is_empty() {
        let mut slot_str = format!(":{}", node.slot);
        if let Some(sub) = &node.subslot {
            slot_str.push('/');
            slot_str.push_str(sub);
        }
        line.push_str(&style.paint("36", &slot_str));
    }
    if !node.repo.is_empty() {
        line.push_str(&style.paint("2", &format!("::{}", node.repo)));
    }
    line
}

fn format_edge_suffix(edge: Option<EdgeMeta>, verbosity: Verbosity, style: Style) -> String {
    if verbosity == Verbosity::Quiet {
        return String::new();
    }
    let Some(e) = edge else {
        return String::new();
    };
    let label = dep_kind_label(e.kind);
    if e.vdb_only {
        format!(" {}", style.paint("33", &format!("({label}; VDB only)")))
    } else {
        format!(" {}", style.paint("2", &format!("({label})")))
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    ctx: &TreeRenderCtx<'_>,
    node: TreeNode,
    prefix: &str,
    edge: Option<EdgeMeta>,
    is_root: bool,
    is_last: bool,
    ancestors: &mut HashSet<TreeNode>,
    expanded: &mut HashSet<TreeNode>,
    out: &mut String,
) {
    let style = ctx.style;
    let (badge, identity) = match node {
        TreeNode::Action(idx) => {
            let action = &ctx.plan.actions[idx];
            (
                action_badge(action, style),
                format_action_identity(action, style),
            )
        }
        TreeNode::Nomerge(idx) => {
            let nm = &ctx.plan.nomerge_nodes[idx];
            (nomerge_badge(style), format_nomerge_identity(nm, style))
        }
    };
    let branch = if is_root {
        String::new()
    } else if is_last {
        style.paint("2", "└─ ")
    } else {
        style.paint("2", "├─ ")
    };
    let kind_suffix = format_edge_suffix(edge, ctx.verbosity, style);

    let in_cycle = !ancestors.insert(node);
    let already = !in_cycle && !expanded.insert(node);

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
            ancestors.remove(&node);
        }
        return;
    }

    let tail = match node {
        TreeNode::Action(idx) => {
            let action = &ctx.plan.actions[idx];
            let is_barrier = ctx
                .barrier_keys
                .contains(&(action.cpv.as_str(), action_kind_tag(action.kind)));
            format_action_tail(action, ctx.expand, is_barrier, ctx.verbosity, style)
        }
        TreeNode::Nomerge(_) => String::new(),
    };
    out.push_str(&format!(
        "{badge} {prefix}{branch}{identity}{kind_suffix}{tail}\n"
    ));

    // Deduplicate multiple edge classes pointing to the same child node.
    let mut children: Vec<(TreeNode, EdgeMeta)> = Vec::new();
    let mut seen_child: HashSet<TreeNode> = HashSet::new();
    match node {
        TreeNode::Action(idx) => {
            let action = &ctx.plan.actions[idx];
            for dep in &action.deps {
                if dep.target_index >= ctx.plan.actions.len() || dep.target_index == idx {
                    continue;
                }
                let child = TreeNode::Action(dep.target_index);
                if seen_child.insert(child) {
                    children.push((
                        child,
                        EdgeMeta {
                            kind: dep.kind,
                            vdb_only: false,
                        },
                    ));
                }
            }
        }
        TreeNode::Nomerge(idx) => {
            let nm = &ctx.plan.nomerge_nodes[idx];
            for dep in &nm.deps {
                let child = match dep.target {
                    NomergeTarget::Action(t) if t < ctx.plan.actions.len() => TreeNode::Action(t),
                    NomergeTarget::Nomerge(t) if t < ctx.plan.nomerge_nodes.len() && t != idx => {
                        TreeNode::Nomerge(t)
                    }
                    NomergeTarget::Action(_) | NomergeTarget::Nomerge(_) => continue,
                };
                if seen_child.insert(child) {
                    children.push((
                        child,
                        EdgeMeta {
                            kind: dep.kind,
                            vdb_only: dep.vdb_only,
                        },
                    ));
                }
            }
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
    for (pos, (child_node, child_edge)) in children.into_iter().enumerate() {
        render_tree_node(
            ctx,
            child_node,
            &child_prefix,
            Some(child_edge),
            false,
            pos + 1 == len,
            ancestors,
            expanded,
            out,
        );
    }
    ancestors.remove(&node);
}
