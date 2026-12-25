//! Pure-Rust terminal width, ANSI clipping, and OSC escape helpers (zero
//! external dependencies, zero `unsafe`).
//!
//! Covers:
//! - Unicode display width (`char_display_width`) handling East Asian wide
//!   characters, fullwidth forms, emoji, and zero-width combining marks.
//! - ANSI-safe `visible_len` and `clip_ansi` (preserving CSI/OSC escapes and
//!   never overflowing `max_cols` on double-width characters).
//! - `xterm-title` (`OSC 0`: `\x1b]0;...\x07`) and terminal progress bar
//!   (`OSC 9;4`: `\x1b]9;4;<state>;<pct>\x07`) sequence formatters.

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

/// Returns whether the current `TERM` environment variable is `"dumb"`.
pub(crate) fn is_dumb_term() -> bool {
    std::env::var_os("TERM").is_some_and(|v| v == "dumb")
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
}
