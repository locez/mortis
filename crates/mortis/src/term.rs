//! Pure-Rust terminal width, ANSI clipping, OSC escape, and synchronized
//! in-place frame redraw helpers (zero external dependencies, zero `unsafe`).
//!
//! Covers:
//! - Unicode display width (`char_display_width`) handling East Asian wide
//!   characters, fullwidth forms, emoji, and zero-width combining marks.
//! - ANSI-safe `visible_len` and `clip_ansi` (preserving CSI/OSC escapes and
//!   never overflowing `max_cols` on double-width characters).
//! - `xterm-title` (`OSC 0`: `\x1b]0;...\x07`) and terminal progress bar
//!   (`OSC 9;4`: `\x1b]9;4;<state>;<pct>\x07`) sequence formatters.
//! - Shared DEC Synchronized Output (`\x1b[?2026h`..`\x1b[?2026l`) in-place
//!   frame controller (`AnsiFrame`) and small dashboard formatting helpers
//!   shared between `weave_dash*` and `sync/dash.rs`.

use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

use crate::output::Style;

/// DEC Synchronized Output start/end markers (silently ignored by legacy VT100).
const SYNC_START: &str = "\x1b[?2026h";
const SYNC_END: &str = "\x1b[?2026l";
const CURSOR_HIDE: &str = "\x1b[?25l";
const CURSOR_SHOW: &str = "\x1b[?25h";

/// Terminal progress bar state for `OSC 9;4` (ConEmu / Windows Terminal /
/// Ghostty / Kitty / Foot / WezTerm / VTE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OscProgress {
    /// Remove progress indicator (`\x1b]9;4;0;0\x07`).
    Clear,
    /// Determinate normal progress 0..=100 (`\x1b]9;4;1;<pct>\x07`).
    Normal(u8),
    /// Indeterminate / pulsing progress (`\x1b]9;4;3;0\x07`).
    Indeterminate,
}

/// Formats an `OSC 9;4` terminal progress sequence.
pub(crate) fn osc_progress(state: OscProgress) -> String {
    match state {
        OscProgress::Clear => "\x1b]9;4;0;0\x07".to_owned(),
        OscProgress::Normal(pct) => format!("\x1b]9;4;1;{}\x07", pct.min(100)),
        OscProgress::Indeterminate => "\x1b]9;4;3;0\x07".to_owned(),
    }
}

/// Formats an `OSC 0` (`xterm-title`) sequence, stripping ASCII control bytes
/// so package names or notices can never inject terminal escapes.
pub(crate) fn osc_title(title: &str) -> String {
    let mut out = String::with_capacity(title.len() + 6);
    out.push_str("\x1b]0;");
    for ch in title.chars() {
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out.push('\x07');
    out
}

/// Returns the sequence that resets both `OSC 9;4` progress (`0;0`) and `OSC 0` title.
pub(crate) fn osc_reset_all() -> String {
    format!("{}{}", osc_progress(OscProgress::Clear), osc_title(""))
}

/// Shared synchronized ANSI/OSC in-place frame controller used by live TTY
/// dashboards (`weave_dash` and `sync/dash`). Callers MUST gate usage on
/// `stderr_interactive_ansi(color)` so `--color=never`/`NO_COLOR=1`/`TERM=dumb`
/// emit zero `\x1b` bytes.
#[derive(Debug, Default)]
pub(crate) struct AnsiFrame {
    /// Previously drawn lines for in-place rewind and identical-frame skipping.
    pub(crate) last_lines: Vec<String>,
    /// Whether the terminal cursor is currently hidden.
    pub(crate) cursor_hidden: bool,
    /// Whether `OSC 9;4` progress and `OSC 0` title sequences are enabled.
    pub(crate) osc_enabled: bool,
    /// Last emitted `OSC 9;4` progress state (for deduplication).
    pub(crate) last_osc_progress: Option<OscProgress>,
    /// Last emitted `OSC 0` title text (for deduplication).
    pub(crate) last_osc_title: String,
}

impl AnsiFrame {
    /// Creates a new frame controller with optional `OSC 9;4` / `OSC 0` updates.
    pub(crate) fn new(osc_enabled: bool) -> Self {
        Self {
            osc_enabled,
            ..Self::default()
        }
    }

    fn push_rewind(buf: &mut String, prev: usize) {
        if prev > 1 {
            let _ = write!(buf, "\x1b[{}A\r", prev - 1);
        } else if prev == 1 {
            buf.push('\r');
        }
    }

    fn has_active_osc(&self) -> bool {
        self.osc_enabled && (self.last_osc_progress.is_some() || !self.last_osc_title.is_empty())
    }

    fn push_osc_updates(&mut self, buf: &mut String, osc: impl FnOnce() -> (OscProgress, String)) {
        if !self.osc_enabled {
            return;
        }
        let (prog, title) = osc();
        if self.last_osc_progress != Some(prog) {
            buf.push_str(&osc_progress(prog));
            self.last_osc_progress = Some(prog);
        }
        if self.last_osc_title != title {
            buf.push_str(&osc_title(&title));
            self.last_osc_title = title;
        }
    }

    fn push_osc_reset(&mut self, buf: &mut String) {
        if self.has_active_osc() {
            buf.push_str(&osc_reset_all());
            self.last_osc_progress = None;
            self.last_osc_title.clear();
        }
    }

    /// Redraws `lines` in place inside a single atomic synchronized write
    /// (`\x1b[?2026h`..`\x1b[?2026l`), skipping identical frames and only
    /// emitting `\x1b[J` when the frame shrinks.
    pub(crate) fn draw(
        &mut self,
        out: &mut impl Write,
        lines: Vec<String>,
        osc: impl FnOnce() -> (OscProgress, String),
    ) -> bool {
        if !self.last_lines.is_empty() && lines == self.last_lines {
            return false;
        }
        let prev = self.last_lines.len();
        let mut buf = String::with_capacity(512);
        buf.push_str(SYNC_START);
        if !self.cursor_hidden {
            buf.push_str(CURSOR_HIDE);
            self.cursor_hidden = true;
        }
        Self::push_rewind(&mut buf, prev);
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                buf.push('\n');
            }
            buf.push_str(line);
            buf.push_str("\x1b[K");
        }
        if lines.len() < prev {
            buf.push_str("\x1b[J");
        }
        self.push_osc_updates(&mut buf, osc);
        buf.push_str(SYNC_END);
        let _ = out.write_all(buf.as_bytes());
        let _ = out.flush();
        self.last_lines = lines;
        true
    }

    /// Clears any rendered frame, restores cursor visibility, and resets
    /// `OSC 9;4` + `OSC 0` in one atomic synchronized write. Never emits `\x1b[0A`.
    pub(crate) fn clear(&mut self, out: &mut impl Write) {
        let prev = self.last_lines.len();
        if prev == 0 && !self.cursor_hidden && !self.has_active_osc() {
            return;
        }
        let mut buf = String::with_capacity(96);
        buf.push_str(SYNC_START);
        if prev > 0 {
            Self::push_rewind(&mut buf, prev);
            buf.push_str("\x1b[J");
            self.last_lines.clear();
        }
        if self.cursor_hidden {
            buf.push_str(CURSOR_SHOW);
            self.cursor_hidden = false;
        }
        self.push_osc_reset(&mut buf);
        buf.push_str(SYNC_END);
        let _ = out.write_all(buf.as_bytes());
        let _ = out.flush();
    }

    /// Prints permanent `milestone` line(s) above the live frame and either
    /// closes/resets (when `next_lines` is `None`) or redraws `next_lines`
    /// below in one atomic synchronized write (zero flicker).
    pub(crate) fn emit_line_and_draw(
        &mut self,
        out: &mut impl Write,
        milestone: &str,
        next_lines: Option<Vec<String>>,
        osc: impl FnOnce() -> (OscProgress, String),
    ) {
        let prev = self.last_lines.len();
        let mut buf = String::with_capacity(512);
        buf.push_str(SYNC_START);
        Self::push_rewind(&mut buf, prev);
        let mut written = 0usize;
        for part in milestone.split('\n') {
            buf.push_str(part);
            buf.push_str("\x1b[K\n");
            written += 1;
        }
        match next_lines {
            None => {
                if written < prev {
                    buf.push_str("\x1b[J");
                }
                self.last_lines.clear();
                if self.cursor_hidden {
                    buf.push_str(CURSOR_SHOW);
                    self.cursor_hidden = false;
                }
                self.push_osc_reset(&mut buf);
            }
            Some(lines) => {
                if !self.cursor_hidden {
                    buf.push_str(CURSOR_HIDE);
                    self.cursor_hidden = true;
                }
                for (i, line) in lines.iter().enumerate() {
                    if i > 0 {
                        buf.push('\n');
                    }
                    buf.push_str(line);
                    buf.push_str("\x1b[K");
                }
                if written + lines.len() < prev {
                    buf.push_str("\x1b[J");
                }
                self.push_osc_updates(&mut buf, osc);
                self.last_lines = lines;
            }
        }
        buf.push_str(SYNC_END);
        let _ = out.write_all(buf.as_bytes());
        let _ = out.flush();
    }
}

/// Rollover threshold (in milliseconds) where `{:.1}` seconds formatting would
/// round to `60.0`; values at or above this switch to `m`/`h`/`d` formatting.
const LONG_DURATION_ROLLOVER_MS: u64 = 59_950;

fn round_ms_to_secs(ms: u64) -> u64 {
    ms / 1000 + u64::from(ms % 1000 >= 500)
}

/// Formats a whole-second duration `>= 60s` while always preserving seconds:
/// `{}m{:02}s`, `{}h{:02}m{:02}s`, or `{}d{:02}h{:02}m{:02}s`.
fn format_long_secs(secs: u64) -> String {
    if secs >= 86_400 {
        let days = secs / 86_400;
        let rem = secs % 86_400;
        format!(
            "{days}d{:02}h{:02}m{:02}s",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    } else if secs >= 3600 {
        format!(
            "{}h{:02}m{:02}s",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    } else {
        format!("{}m{:02}s", secs / 60, secs % 60)
    }
}

/// Formats elapsed milliseconds in spaced human-readable form (`250 ms`,
/// `1.5 s`, `4m12s`, `1h03m12s`, `1d02h03m04s`), rolling over at `59_950 ms`
/// so `60.0 s` is never rendered.
pub(crate) fn format_ms(ms: u64) -> String {
    if ms >= LONG_DURATION_ROLLOVER_MS {
        format_long_secs(round_ms_to_secs(ms))
    } else if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

/// Formats elapsed milliseconds in compact form (`250ms`, `1.5s`, `4m12s`,
/// `1h03m12s`, `1d02h03m04s`), rolling over at `59_950 ms` so `60.0s` is never
/// rendered.
pub(crate) fn format_ms_compact(ms: u64) -> String {
    if ms >= LONG_DURATION_ROLLOVER_MS {
        format_long_secs(round_ms_to_secs(ms))
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

/// Formats elapsed milliseconds in compact seconds form for TTY milestone and
/// active-operation timers (`0.4s`, `11.8s`, `4m12s`, `1h03m12s`,
/// `1d02h03m04s`), rolling over at `59_950 ms` so `60.0s` is never rendered.
pub(crate) fn format_compact_secs(ms: u64) -> String {
    if ms >= LONG_DURATION_ROLLOVER_MS {
        format_long_secs(round_ms_to_secs(ms))
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// Formats a compact elapsed duration (`5s`, `4m12s`, `1h03m`, `1d02h03m`).
pub(crate) fn format_secs_short(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 86_400 {
        let days = secs / 86_400;
        let rem = secs % 86_400;
        format!("{days}d{:02}h{:02}m", rem / 3600, (rem % 3600) / 60)
    } else if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// Renders a fixed-width `[███░░░]` progress bar with `style` (zero ANSI when plain).
pub(crate) fn render_progress_bar(filled: usize, width: usize, style: Style) -> String {
    let clamped = filled.min(width);
    format!(
        "[{}{}]",
        style.paint("32;1", &"█".repeat(clamped)),
        style.paint("2", &"░".repeat(width - clamped))
    )
}

/// Computes how many child rows fit within `budget`, reserving one row for a
/// `+{extra} more` overflow indicator when `total > budget`.
pub(crate) const fn capped_visible_count(total: usize, budget: usize) -> usize {
    if total <= budget {
        total
    } else {
        budget.saturating_sub(1)
    }
}

/// Formats one vertical-tree branch connector (`  ├─ ` or `  └─ `).
pub(crate) fn tree_branch(is_last: bool, style: Style) -> String {
    style.paint("2", if is_last { "  └─ " } else { "  ├─ " })
}

/// Formats a width-clipped `  └─ +{extra} more` vertical-tree overflow row.
pub(crate) fn more_tree_line(extra: usize, style: Style, limit: usize) -> String {
    clip_ansi(
        &format!(
            "{}{}",
            tree_branch(true, style),
            style.paint("2", &format!("+{extra} more"))
        ),
        limit,
    )
}

/// Estimates terminal cell width of `ch` (`0` for control & combining marks,
/// `2` for East Asian Wide/Fullwidth & standard wide emoji, `1` otherwise).
///
/// Box-drawing (`U+2500..=U+257F`), block elements (`U+2580..=U+259F`), and
/// punctuation like `…` (`U+2026`) intentionally remain width `1`.
pub(crate) fn char_display_width(ch: char) -> usize {
    let u = ch as u32;
    if u < 0x20 || (0x7f..=0x9f).contains(&u) || u == 0x00AD {
        return 0;
    }
    if is_zero_width(u) {
        return 0;
    }
    if is_wide(u) {
        return 2;
    }
    1
}

fn is_zero_width(u: u32) -> bool {
    matches!(
        u,
        0x0300..=0x036F   // Combining Diacritical Marks
        | 0x0483..=0x0489 // Cyrillic combining marks
        | 0x0591..=0x05BD // Hebrew combining marks
        | 0x05BF
        | 0x05C1..=0x05C2
        | 0x05C4..=0x05C5
        | 0x05C7
        | 0x0610..=0x061A // Arabic combining marks
        | 0x064B..=0x065F
        | 0x0670
        | 0x06D6..=0x06DC
        | 0x06DF..=0x06E4
        | 0x06E7..=0x06E8
        | 0x06EA..=0x06ED
        | 0x0E31          // Thai combining marks
        | 0x0E34..=0x0E3A
        | 0x0E47..=0x0E4E
        | 0x1AB0..=0x1AFF // Combining Diacritical Marks Extended
        | 0x1DC0..=0x1DFF // Combining Diacritical Marks Supplement
        | 0x200B..=0x200F // Zero-width spaces / marks
        | 0x202A..=0x202E // Bidi embedding controls
        | 0x2060..=0x206F // Word joiner / invisible operators
        | 0x20D0..=0x20FF // Combining Diacritical Marks for Symbols
        | 0xFE00..=0xFE0F // Variation Selectors
        | 0xFE20..=0xFE2F // Combining Half Marks
        | 0xFEFF          // BOM / ZWNBSP
        | 0xE0100..=0xE01EF // Variation Selectors Supplement
    )
}

fn is_wide(u: u32) -> bool {
    matches!(
        u,
        0x1100..=0x115F     // Hangul Jamo init
        | 0x2329..=0x232A   // Angle brackets
        | 0x2E80..=0x303E   // CJK Radicals..CJK Symbols (excl. U+303F halfwidth)
        | 0x3041..=0x33FF   // Hiragana..CJK Compatibility
        | 0x3400..=0x4DBF   // CJK Unified Ideographs Extension A
        | 0x4E00..=0x9FFF   // CJK Unified Ideographs
        | 0xA000..=0xA4CF   // Yi Syllables & Radicals
        | 0xA960..=0xA97F   // Hangul Jamo Extended-A
        | 0xAC00..=0xD7A3   // Hangul Syllables
        | 0xF900..=0xFAFF   // CJK Compatibility Ideographs
        | 0xFE10..=0xFE19   // Vertical Forms
        | 0xFE30..=0xFE6F   // CJK Compatibility Forms & Small Form Variants
        | 0xFF01..=0xFF60   // Fullwidth ASCII Variants
        | 0xFFE0..=0xFFE6   // Fullwidth Symbol Variants
        | 0x1F300..=0x1F64F // Misc Symbols & Pictographs, Emoticons
        | 0x1F680..=0x1F6FF // Transport & Map Symbols
        | 0x1F900..=0x1F9FF // Supplemental Symbols & Pictographs
        | 0x1FA70..=0x1FAFF // Symbols & Pictographs Extended-A
        | 0x20000..=0x2FFFD // CJK Extensions B..F
        | 0x30000..=0x3FFFD // CJK Extension G+
    )
}

/// Skips one ANSI CSI (`\x1b[...`) or OSC (`\x1b]...(\x07|\x1b\\)`) sequence
/// starting at `bytes[i]`, returning the byte index immediately after it.
fn skip_escape(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&0x1b) {
        return None;
    }
    match bytes.get(i + 1) {
        Some(b'[') => {
            let mut j = i + 2;
            while j < bytes.len() && !(0x40..=0x7e).contains(&bytes[j]) {
                j += 1;
            }
            Some((j + 1).min(bytes.len()))
        }
        Some(b']') => {
            let mut j = i + 2;
            while j < bytes.len() {
                if bytes[j] == 0x07 {
                    return Some(j + 1);
                }
                if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                    return Some(j + 2);
                }
                j += 1;
            }
            Some(bytes.len())
        }
        _ => None,
    }
}

/// Counts visible display columns, ignoring ANSI CSI/OSC escape sequences and
/// honoring East Asian wide & zero-width combining characters.
pub(crate) fn visible_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut cols = 0;
    while i < bytes.len() {
        if let Some(next) = skip_escape(bytes, i) {
            i = next;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        cols += char_display_width(ch);
        i += ch.len_utf8();
    }
    cols
}

/// Truncates `s` to at most `max_cols` visible display columns, preserving
/// ANSI CSI/OSC escapes, never splitting wide characters past `max_cols`, and
/// appending `…` + `\x1b[0m` if clipped mid-string.
pub(crate) fn clip_ansi(s: &str, max_cols: usize) -> String {
    if visible_len(s) <= max_cols {
        return s.to_owned();
    }
    if max_cols == 0 {
        return String::new();
    }
    let keep = max_cols.saturating_sub(1);
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut vis = 0;
    let mut saw_ansi = false;
    let mut out = String::with_capacity(s.len());
    while i < bytes.len() {
        if let Some(next) = skip_escape(bytes, i) {
            saw_ansi = true;
            out.push_str(&s[i..next]);
            i = next;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        let w = char_display_width(ch);
        if w == 0 {
            if vis <= keep {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            break;
        }
        if vis + w > keep {
            break;
        }
        out.push(ch);
        vis += w;
        i += ch.len_utf8();
    }
    out.push('…');
    if saw_ansi {
        out.push_str("\x1b[0m");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_width_handles_ascii_box_drawing_combining_and_cjk() {
        assert_eq!(visible_len("hello"), 5);
        assert_eq!(visible_len("\x1b[32;1mhello\x1b[0m"), 5);
        // Box drawing and progress blocks stay single-width.
        assert_eq!(visible_len("  ├─ ██░░…"), 10);
        // Combining acute accent adds 0 width.
        assert_eq!(visible_len("e\u{0301}clair"), 6);
        // East Asian wide characters count as 2 columns each.
        assert_eq!(visible_len("中文"), 4);
        assert_eq!(visible_len("pkg-日本語-1.0"), 14);
        // OSC sequences add 0 width.
        assert_eq!(visible_len("\x1b]0;title\x07ok"), 2);
    }

    #[test]
    fn clip_ansi_never_overflows_on_wide_characters_or_combining_marks() {
        // 4 wide chars = 8 cols. Clipping to 6 cols keeps 2 wide chars (4 cols) + `…` (1 col) = 5 <= 6.
        let cjk = "\x1b[32m中文測試\x1b[0m";
        let clipped = clip_ansi(cjk, 6);
        assert_eq!(clipped, "\x1b[32m中文…\x1b[0m");
        assert!(visible_len(&clipped) <= 6, "got {}", visible_len(&clipped));

        // Clipping to 5 cols also keeps 2 wide chars (4 cols) + `…` (1 col) = 5.
        let clipped5 = clip_ansi(cjk, 5);
        assert_eq!(clipped5, "\x1b[32m中文…\x1b[0m");
        assert_eq!(visible_len(&clipped5), 5);

        // Clipping to 4 cols can only fit 1 wide char (2 cols) + `…` (1 col) = 3 <= 4.
        let clipped4 = clip_ansi(cjk, 4);
        assert_eq!(clipped4, "\x1b[32m中…\x1b[0m");
        assert_eq!(visible_len(&clipped4), 3);

        // Combining mark stays attached to kept base character.
        let accent = "re\u{0301}sume\u{0301}";
        let clipped_acc = clip_ansi(accent, 4);
        assert_eq!(clipped_acc, "re\u{0301}s…");
        assert_eq!(visible_len(&clipped_acc), 4);
    }

    #[test]
    fn osc_formatters_emit_valid_sequences_and_strip_controls() {
        assert_eq!(osc_progress(OscProgress::Clear), "\x1b]9;4;0;0\x07");
        assert_eq!(osc_progress(OscProgress::Normal(42)), "\x1b]9;4;1;42\x07");
        assert_eq!(osc_progress(OscProgress::Normal(150)), "\x1b]9;4;1;100\x07");
        assert_eq!(osc_progress(OscProgress::Indeterminate), "\x1b]9;4;3;0\x07");
        assert_eq!(
            osc_title("mortis: build\x1b[31m\nfoo"),
            "\x1b]0;mortis: build[31mfoo\x07"
        );
    }

    #[test]
    fn duration_formatters_cover_subminute_rollover_hours_and_days() {
        let ms_cases = [
            (0, "0 ms", "0ms", "0.0s"),
            (400, "400 ms", "400ms", "0.4s"),
            (999, "999 ms", "999ms", "1.0s"),
            (1_000, "1.0 s", "1.0s", "1.0s"),
            (59_949, "59.9 s", "59.9s", "59.9s"),
            (59_950, "1m00s", "1m00s", "1m00s"),
            (60_000, "1m00s", "1m00s", "1m00s"),
            (60_499, "1m00s", "1m00s", "1m00s"),
            (60_500, "1m01s", "1m01s", "1m01s"),
            (252_000, "4m12s", "4m12s", "4m12s"),
            (3_599_000, "59m59s", "59m59s", "59m59s"),
            (3_599_500, "1h00m00s", "1h00m00s", "1h00m00s"),
            (3_600_000, "1h00m00s", "1h00m00s", "1h00m00s"),
            (3_725_400, "1h02m05s", "1h02m05s", "1h02m05s"),
            (3_792_000, "1h03m12s", "1h03m12s", "1h03m12s"),
            (86_399_499, "23h59m59s", "23h59m59s", "23h59m59s"),
            (86_399_500, "1d00h00m00s", "1d00h00m00s", "1d00h00m00s"),
            (86_400_000, "1d00h00m00s", "1d00h00m00s", "1d00h00m00s"),
            (93_784_000, "1d02h03m04s", "1d02h03m04s", "1d02h03m04s"),
        ];
        for (ms, spaced, compact, secs_compact) in ms_cases {
            assert_eq!(format_ms(ms), spaced, "format_ms({ms})");
            assert_eq!(format_ms_compact(ms), compact, "format_ms_compact({ms})");
            assert_eq!(
                format_compact_secs(ms),
                secs_compact,
                "format_compact_secs({ms})"
            );
        }

        let short_cases = [
            (0, "0s"),
            (59, "59s"),
            (60, "1m00s"),
            (252, "4m12s"),
            (3_599, "59m59s"),
            (3_600, "1h00m"),
            (3_792, "1h03m"),
            (86_399, "23h59m"),
            (86_400, "1d00h00m"),
            (93_784, "1d02h03m"),
        ];
        for (secs, expected) in short_cases {
            assert_eq!(
                format_secs_short(Duration::from_secs(secs)),
                expected,
                "format_secs_short({secs}s)"
            );
        }
    }
}
