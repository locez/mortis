//! Pure row-layout and ANSI rendering for `weave_dash` (`Progress`, `Pretend`,
//! `Fetch`, `Build`, `Merge`/`Unmerge`, `Finalize`, and standalone `DashMode::Fetch`).

use std::time::{Duration, Instant};

use mortis_exec::LiveHostLoad;
use mortis_plan::ExecItemOutcome;

use crate::output::{Style, human_bytes};
use crate::term::{
    capped_visible_count, char_display_width, clip_ansi, format_compact_secs, format_secs_short,
    more_tree_line, render_progress_bar, tree_branch, visible_len,
};
use crate::weave_dash::{
    ActiveBuild, ActiveFile, AdmissionView, DashMode, LiveState, MAX_FETCH_SHOWN, PretendState,
};

/// Progress bar width in display columns.
const BAR_WIDTH: usize = 20;

/// Formats all width-clipped and height-capped live dashboard lines (pure
/// function for tests; honors `s.max_rows` when set).
pub(crate) fn dashboard_lines(
    s: &LiveState,
    now: Instant,
    style: Style,
    cols: usize,
) -> Vec<String> {
    let limit = cols.saturating_sub(1);
    let mut lines = match s.mode {
        DashMode::Prune => vec![
            clip_ansi(&progress_line(s, now, style), limit),
            clip_ansi(&bottom_row(s, now, style), limit),
        ],
        DashMode::Fetch => {
            let mut out = Vec::with_capacity(1 + s.active_files.len());
            out.push(clip_ansi(&fetch_dashboard_header(s, now, style), limit));
            let budget = s.max_rows.map_or(MAX_FETCH_SHOWN, |cap| {
                cap.saturating_sub(1).min(MAX_FETCH_SHOWN)
            });
            push_fetch_tree_children(&mut out, s, now, style, limit, budget);
            out
        }
        DashMode::Weave => {
            let load_row = s.host_load.as_ref().and_then(|l| load_line(l, style));
            let base = 4 + usize::from(s.pretend.is_some()) + usize::from(load_row.is_some());
            let (fetch_budget, build_budget) = allocate_child_budgets(
                s.max_rows,
                base,
                s.active_files.len().min(MAX_FETCH_SHOWN),
                s.building.len(),
            );
            let mut out = Vec::with_capacity(base + s.active_files.len() + s.building.len());
            out.push(clip_ansi(&progress_line(s, now, style), limit));
            if let Some(p) = &s.pretend {
                out.push(clip_ansi(&pretend_line(p, style), limit));
            }
            push_fetch_lines(&mut out, s, now, style, limit, fetch_budget);
            push_build_lines(&mut out, s, now, style, limit, build_budget);
            out.push(clip_ansi(&bottom_row(s, now, style), limit));
            if let Some(line) = load_row {
                out.push(clip_ansi(&line, limit));
            }
            out
        }
    };
    if let Some(cap) = s.max_rows {
        lines.truncate(cap.max(1));
    }
    lines
}

fn allocate_child_budgets(
    max_rows: Option<usize>,
    base_rows: usize,
    fetch_need: usize,
    build_need: usize,
) -> (usize, usize) {
    let Some(cap) = max_rows else {
        return (MAX_FETCH_SHOWN, usize::MAX);
    };
    let avail = cap.saturating_sub(base_rows);
    if fetch_need + build_need <= avail {
        return (fetch_need, build_need);
    }
    if fetch_need == 0 {
        return (0, avail);
    }
    if build_need == 0 {
        return (avail.min(MAX_FETCH_SHOWN), 0);
    }
    let half = avail / 2;
    let mut fb = fetch_need.min(half);
    let bb = build_need.min(avail.saturating_sub(fb));
    let rem = avail.saturating_sub(fb + bb);
    if rem > 0 {
        fb = (fb + rem).min(fetch_need);
    }
    (fb, bb)
}

fn row_label(name: &str, code: &str, style: Style) -> String {
    let pad = 9usize.saturating_sub(name.len());
    format!("{}{}", style.paint(code, name), " ".repeat(pad))
}

/// ANSI SGR color code per build phase (light/dark-terminal safe and aligned
/// with mortis's semantic palette: red stays reserved for errors/overload,
/// green for merge/packages, and magenta for binary packaging).
fn phase_color_code(phase: &str) -> &'static str {
    match phase {
        "unpack" | "prepare" => "2", // dim (early prep)
        "configure" => "36",         // cyan
        "compile" => "33",           // yellow (heavy active build)
        "test" => "33;1",            // bold yellow
        "install" => "32;1",         // bold green (distinct from regular green cpv)
        "package" => "35",           // magenta (matches [bin] palette)
        _ => "36",                   // cyan (unknown fallback)
    }
}

fn render_bar(filled: usize, style: Style) -> String {
    render_progress_bar(filled, BAR_WIDTH, style)
}

fn progress_line(s: &LiveState, now: Instant, style: Style) -> String {
    let mut merged = 0usize;
    let mut unmerged = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    for outcome in s.outcomes.values() {
        match outcome {
            ExecItemOutcome::Merged => merged += 1,
            ExecItemOutcome::Unmerged => unmerged += 1,
            ExecItemOutcome::Failed => failed += 1,
            ExecItemOutcome::Skipped => skipped += 1,
            _ => {}
        }
    }
    let done = (merged + unmerged + failed + skipped).min(s.total);
    let filled = (done * BAR_WIDTH).checked_div(s.total).unwrap_or(0);
    let bar = render_bar(filled, style);
    let width = s.total.to_string().len().max(2);
    let failed_text = format!("{failed} failed");
    let failed_col = if failed > 0 {
        style.paint("31;1", &failed_text)
    } else {
        style.paint("2", &failed_text)
    };
    let sep = style.paint("2", "  |  ");
    let mut parts = if s.mode == DashMode::Prune {
        let count_str = format!("{unmerged:>width$}/{} unmerged", s.total);
        let unmerged_col = if unmerged > 0 {
            style.paint("35;1", &count_str)
        } else {
            count_str
        };
        vec![unmerged_col]
    } else {
        let count_str = format!("{merged:>width$}/{} merged", s.total);
        let merged_col = if merged > 0 {
            style.paint("32;1", &count_str)
        } else {
            count_str
        };
        let mut p = vec![merged_col];
        if unmerged > 0 {
            p.push(style.paint("35;1", &format!("{unmerged} unmerged")));
        }
        p
    };
    if skipped > 0 {
        parts.push(style.paint("33;1", &format!("{skipped} skipped")));
    }
    parts.push(failed_col);
    parts.push(style.paint(
        "36",
        &format_secs_short(now.saturating_duration_since(s.started_at)),
    ));
    format!(
        "{}{bar} {}",
        row_label("Progress", "1", style),
        parts.join(&sep)
    )
}

fn pretend_line(p: &PretendState, style: Style) -> String {
    let pfx = row_label("Pretend", "36;1", style);
    let badge = style.paint("36;1", &format!("[{}/{}]", p.done, p.total));
    match &p.current {
        Some(cpv) => format!("{pfx}{badge} {}", style.paint("32", cpv)),
        None => format!(
            "{pfx}{badge} {}",
            style.paint("2", "running pkg_pretend...")
        ),
    }
}

fn fetch_dashboard_header(s: &LiveState, now: Instant, style: Style) -> String {
    let active_bytes: u64 = s.active_files.values().map(|f| f.bytes).sum();
    let total_done_bytes = s.fetch_done_bytes.saturating_add(active_bytes);
    let agg_rate: f64 = s.active_files.values().map(|f| f.effective_rate(now)).sum();

    let filled = if s.fetch_total_bytes > 0 {
        let clamped = total_done_bytes.min(s.fetch_total_bytes);
        ((clamped as u128 * BAR_WIDTH as u128) / s.fetch_total_bytes as u128) as usize
    } else {
        (s.fetch_done_count.min(s.total) * BAR_WIDTH)
            .checked_div(s.total)
            .unwrap_or(0)
    };
    let bar = render_bar(filled, style);
    let sep = style.paint("2", "  |  ");
    let width = s.total.to_string().len().max(2);
    let count_str = format!("{:>width$}/{}", s.fetch_done_count, s.total);
    let mut parts = vec![style.paint("32;1", &count_str)];

    let xfer = if s.fetch_total_bytes > 0 {
        format_transfer(total_done_bytes, Some(s.fetch_total_bytes))
    } else {
        human_bytes(total_done_bytes)
    };
    parts.push(style.paint("36", &xfer));

    if agg_rate >= 1024.0 {
        parts.push(style.paint("36;1", &format!("{}/s", human_bytes(agg_rate as u64))));
        if s.fetch_total_bytes > total_done_bytes {
            let rem = (s.fetch_total_bytes - total_done_bytes) as f64;
            let eta_secs = (rem / agg_rate).ceil().min(86_400.0) as u64;
            parts.push(style.paint(
                "2",
                &format!("ETA {}", format_secs_short(Duration::from_secs(eta_secs))),
            ));
        }
    } else {
        parts.push(style.paint(
            "36",
            &format_secs_short(now.saturating_duration_since(s.started_at)),
        ));
    }
    if s.fetch_failed_count > 0 {
        parts.push(style.paint("31;1", &format!("{} failed", s.fetch_failed_count)));
    }
    format!(
        "{}{bar} {}",
        row_label("Fetch", "36;1", style),
        parts.join(&sep)
    )
}

fn push_fetch_lines(
    out: &mut Vec<String>,
    s: &LiveState,
    now: Instant,
    style: Style,
    limit: usize,
    child_budget: usize,
) {
    let pfx = row_label("Fetch", "36;1", style);
    if s.active_files.is_empty() {
        let status = if s.fetched_files.is_empty() {
            style.paint("2", "idle")
        } else {
            let n = s.fetched_files.len();
            let noun = if n == 1 { "file" } else { "files" };
            style.paint("32", &format!("done ({n} {noun})"))
        };
        out.push(clip_ansi(&format!("{pfx}{status}"), limit));
        return;
    }
    let badge = style.paint("36;1", &format!("[{} active]", s.active_files.len()));
    out.push(clip_ansi(&format!("{pfx}{badge}"), limit));
    push_fetch_tree_children(out, s, now, style, limit, child_budget);
}

fn push_fetch_tree_children(
    out: &mut Vec<String>,
    s: &LiveState,
    now: Instant,
    style: Style,
    limit: usize,
    child_budget: usize,
) {
    let total = s.active_files.len();
    if total == 0 || child_budget == 0 {
        return;
    }
    let show_count = capped_visible_count(total, child_budget);
    let shown: Vec<(&String, &ActiveFile)> = s.active_files.iter().take(show_count).collect();
    let extra = total.saturating_sub(shown.len());
    let max_name = limit.saturating_sub(34).max(16);
    let col_w = shown
        .iter()
        .map(|(n, _)| visible_len(n))
        .max()
        .unwrap_or(0)
        .min(max_name)
        .max(24.min(max_name));

    for (idx, (name, f)) in shown.iter().enumerate() {
        let is_last = extra == 0 && idx + 1 == shown.len();
        let short = short_filename(name, col_w);
        let pad = " ".repeat(col_w.saturating_sub(visible_len(&short)) + 2);
        let xfer = format_transfer(f.bytes, f.total);
        let rate = f.effective_rate(now);
        let mut detail = if rate >= 1024.0 {
            format!(
                "{} {}",
                style.paint("36", &xfer),
                style.paint("2", &format!("({}/s)", human_bytes(rate as u64)))
            )
        } else {
            style.paint("36", &xfer)
        };
        if let Some(reason) = &f.retry_reason {
            let short_reason = short_filename(reason, 24);
            detail.push_str(&format!(
                " {}",
                style.paint("33", &format!("[retry #{}: {short_reason}]", f.retries))
            ));
        }
        out.push(clip_ansi(
            &format!("{}{short}{pad}{detail}", tree_branch(is_last, style)),
            limit,
        ));
    }
    if extra > 0 {
        out.push(more_tree_line(extra, style, limit));
    }
}

fn format_admission_suffix(a: &AdmissionView, style: Style) -> Option<String> {
    let text = match (&a.reason, a.waiting) {
        (Some(reason), w) if w > 1 => format!("(waiting: {reason}, {w} queued)"),
        (Some(reason), _) => format!("(waiting: {reason})"),
        (None, 0) => return None,
        (None, w) => format!("({w} queued)"),
    };
    Some(style.paint("33", &text))
}

fn push_build_lines(
    out: &mut Vec<String>,
    s: &LiveState,
    now: Instant,
    style: Style,
    limit: usize,
    child_budget: usize,
) {
    let pfx = row_label("Build", "36;1", style);
    let adm = s
        .admission
        .as_ref()
        .and_then(|a| format_admission_suffix(a, style));
    if s.building.is_empty() {
        if let Some(adm_str) = adm {
            let badge = style.paint("36;1", &format!("[0/{} jobs]", s.max_jobs));
            out.push(clip_ansi(&format!("{pfx}{badge} {adm_str}"), limit));
        } else {
            out.push(clip_ansi(
                &format!("{pfx}{}", style.paint("2", "idle")),
                limit,
            ));
        }
        return;
    }
    let badge = style.paint(
        "36;1",
        &format!("[{}/{} jobs]", s.building.len(), s.max_jobs),
    );
    let js_badge = s.jobserver.map(|(t, c)| {
        let code = if t < c { "33" } else { "36" };
        style.paint(code, &format!("[jobserver {t}/{c}]"))
    });
    let header = match (js_badge, adm) {
        (Some(js), Some(adm_str)) => format!("{pfx}{badge} {js} {adm_str}"),
        (Some(js), None) => format!("{pfx}{badge} {js}"),
        (None, Some(adm_str)) => format!("{pfx}{badge} {adm_str}"),
        (None, None) => format!("{pfx}{badge}"),
    };
    out.push(clip_ansi(&header, limit));

    if child_budget == 0 {
        return;
    }
    let mut active: Vec<(&String, &ActiveBuild)> = s.building.iter().collect();
    active.sort_by(|(ca, ba), (cb, bb)| ba.started_at.cmp(&bb.started_at).then_with(|| ca.cmp(cb)));
    let total = active.len();
    let show_count = capped_visible_count(total, child_budget);
    let shown = &active[..show_count];
    let extra = total.saturating_sub(shown.len());

    let elapsed_strs: Vec<String> = shown
        .iter()
        .map(|(_, b)| format_secs_short(now.saturating_duration_since(b.started_at)))
        .collect();
    let tag_strs: Vec<String> = shown
        .iter()
        .map(|(_, b)| {
            if b.using_jobserver {
                "[js]".to_owned()
            } else {
                format!("-j{}", b.parallel_jobs.max(1))
            }
        })
        .collect();
    let time_w = elapsed_strs
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(3)
        .max(3);
    let tag_w = tag_strs.iter().map(String::len).max().unwrap_or(0);
    let phase_w = shown
        .iter()
        .filter_map(|(_, b)| b.phase.as_deref().map(str::len))
        .max()
        .unwrap_or(0);
    let phase_reserve = if phase_w > 0 { phase_w + 2 } else { 0 };
    let tag_reserve = if tag_w > 0 { tag_w + 2 } else { 0 };
    let max_name = limit
        .saturating_sub(7 + time_w + phase_reserve + tag_reserve)
        .max(16);
    let col_w = shown
        .iter()
        .map(|(c, _)| visible_len(c))
        .max()
        .unwrap_or(0)
        .min(max_name)
        .max(32.min(max_name));

    for (idx, (((cpv, build), elapsed), tag)) in
        shown.iter().zip(&elapsed_strs).zip(&tag_strs).enumerate()
    {
        let is_last = extra == 0 && idx + 1 == shown.len();
        let name = short_filename(cpv, col_w);
        let pad = " ".repeat(col_w.saturating_sub(visible_len(&name)) + 2);
        let phase_col = if phase_w > 0 {
            let p = build.phase.as_deref().unwrap_or("");
            let p_pad = " ".repeat(phase_w.saturating_sub(p.len()) + 2);
            if p.is_empty() {
                p_pad
            } else {
                format!("{}{p_pad}", style.paint(phase_color_code(p), p))
            }
        } else {
            String::new()
        };
        let tag_pad = " ".repeat(tag_w.saturating_sub(tag.len()) + 2);
        let tag_col = format!(
            "{}{tag_pad}",
            style.paint(if build.using_jobserver { "36" } else { "2" }, tag)
        );
        out.push(clip_ansi(
            &format!(
                "{}{}{pad}{phase_col}{tag_col}{}",
                tree_branch(is_last, style),
                style.paint("32", &name),
                style.paint("2", &format!("{elapsed:>time_w$}"))
            ),
            limit,
        ));
    }
    if extra > 0 {
        out.push(more_tree_line(extra, style, limit));
    }
}

fn bottom_row(s: &LiveState, now: Instant, style: Style) -> String {
    if let Some(since) = s.finalizing {
        let elapsed = now.saturating_duration_since(since);
        let suffix = if elapsed >= Duration::from_millis(500) {
            let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
            format!(
                " {}",
                style.paint("2", &format!("({})", format_compact_secs(ms)))
            )
        } else {
            String::new()
        };
        return format!(
            "{}{}{suffix}",
            row_label("Finalize", "36;1", style),
            style.paint("33", "running env-update & ldconfig...")
        );
    }
    merge_line(s, now, style)
}

fn merge_line(s: &LiveState, now: Instant, style: Style) -> String {
    let (pfx, verb, verb_code, cpv_code) = if s.mode == DashMode::Prune {
        (
            row_label("Unmerge", "35;1", style),
            "unmerging",
            "35;1",
            "35",
        )
    } else {
        (row_label("Merge", "32;1", style), "merging", "32;1", "32")
    };
    if let Some((cpv, since)) = &s.merging {
        let ms =
            u64::try_from(now.saturating_duration_since(*since).as_millis()).unwrap_or(u64::MAX);
        return format!(
            "{pfx}{} {} {}",
            style.paint(verb_code, verb),
            style.paint(cpv_code, cpv),
            style.paint("2", &format!("({})", format_compact_secs(ms)))
        );
    }
    if let Some((cpv, snapshot)) = &s.barrier {
        let active = if !s.building.is_empty() {
            s.building.len()
        } else {
            *snapshot
        };
        let detail = if active > 0 {
            let noun = if active == 1 { "build" } else { "builds" };
            format!("(draining {active} {noun})")
        } else {
            "(ready)".to_owned()
        };
        return format!(
            "{pfx}{} {} {}",
            style.paint("33;1", "barrier"),
            style.paint("33;1", cpv),
            style.paint("2", &detail)
        );
    }
    format!("{pfx}{}", style.paint("2", "idle"))
}

fn load_line(load: &LiveHostLoad, style: Style) -> Option<String> {
    let sep = style.paint("2", "  |  ");
    let mut parts = Vec::with_capacity(4);

    if let Some((m1, m5, m15)) = load.load_avg {
        let cores = load.total_cores.max(1);
        let ratio = m1 / cores as f64;
        let m1_code = if ratio >= 1.1 {
            "31;1"
        } else if ratio >= 0.75 {
            "33;1"
        } else {
            "32"
        };
        parts.push(format!(
            "{} {}",
            style.paint(m1_code, &format!("{m1:.2}")),
            style.paint("2", &format!("{m5:.2} {m15:.2} ({cores}c)"))
        ));
    }

    if let Some(cpu) = load.cpu_pct {
        let clamped = cpu.clamp(0.0, 100.0);
        let code = if clamped >= 90.0 { "33;1" } else { "36" };
        parts.push(style.paint(code, &format!("CPU {clamped:.0}%")));
    }

    if let Some(mem) = load.mem
        && mem.total_bytes > 0
    {
        let used = mem.total_bytes.saturating_sub(mem.available_bytes);
        let margin = mortis_exec::safety_margin_bytes(mem.total_bytes);
        let avail_ratio = mem.available_bytes as f64 / mem.total_bytes as f64;
        let code = if avail_ratio < 0.08 || mem.available_bytes < margin {
            "31;1"
        } else if avail_ratio < 0.15 || mem.available_bytes < margin.saturating_mul(2) {
            "33;1"
        } else {
            "36"
        };
        parts.push(format!(
            "RAM {}",
            style.paint(code, &format_transfer(used, Some(mem.total_bytes)))
        ));
    }

    if let Some(psi) = load.psi
        && (psi.some_avg10 >= 1.0 || psi.full_avg10 >= 0.5)
    {
        let code = if psi.some_avg10 >= mortis_exec::PSI_SOME_SHRINK
            || psi.full_avg10 >= mortis_exec::PSI_FULL_SHRINK
        {
            "31;1"
        } else {
            "33;1"
        };
        parts.push(style.paint(code, &format!("PSI {:.1}%", psi.some_avg10)));
    }

    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "{}{}",
        row_label("Load", "36", style),
        parts.join(&sep)
    ))
}

fn short_filename(name: &str, max_cols: usize) -> String {
    if visible_len(name) <= max_cols || max_cols < 6 {
        return name.to_owned();
    }
    let chars: Vec<char> = name.chars().collect();
    let tail_budget = 6usize.min(max_cols / 3);
    let mut tail_chars = Vec::new();
    let mut tail_w = 0;
    for &c in chars.iter().rev() {
        let w = char_display_width(c);
        if tail_w + w > tail_budget {
            break;
        }
        tail_chars.push(c);
        tail_w += w;
    }
    tail_chars.reverse();
    let head_budget = max_cols.saturating_sub(tail_w + 1);
    let mut out = String::new();
    let mut head_w = 0;
    for &c in &chars {
        let w = char_display_width(c);
        if head_w + w > head_budget {
            break;
        }
        out.push(c);
        head_w += w;
    }
    out.push('…');
    out.extend(tail_chars);
    out
}

fn format_transfer(bytes: u64, total: Option<u64>) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let Some(t) = total.filter(|&t| t > 0) else {
        return human_bytes(bytes);
    };
    if t as f64 >= GIB {
        format!("{:.1}/{:.1} GiB", bytes as f64 / GIB, t as f64 / GIB)
    } else if t >= 10 * 1024 * 1024 {
        format!("{:.0}/{:.0} MiB", bytes as f64 / MIB, t as f64 / MIB)
    } else if t >= 1024 * 1024 {
        format!("{:.1}/{:.1} MiB", bytes as f64 / MIB, t as f64 / MIB)
    } else if t >= 1024 {
        format!("{:.0}/{:.0} KiB", bytes as f64 / KIB, t as f64 / KIB)
    } else {
        format!("{bytes}/{t} B")
    }
}
