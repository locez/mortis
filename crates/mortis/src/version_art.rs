//! Interactive TTY `mortis --version` artwork and quote renderer (pure safe
//! Rust, zero external crates). Non-TTY streams, `-V`, `--color=never`,
//! `NO_COLOR`, `TERM=dumb`, and narrow terminals fall back to exact plain
//! `mortis <version>` with zero ANSI escapes.

#[path = "version_art_data.rs"]
mod data;

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::BuildHasher;

use crate::output::{ColorChoice, stdout_interactive_ansi};
use crate::weave_dash::term_cols;

/// Gold frame color (`#d4af5a`) for the half-block portrait border.
const GOLD: &str = "\x1b[38;2;212;175;90m";
/// Luminance ramp from dark to bright for colored ASCII portrait rendering.
const RAMP: &[u8] = b" .'`^\",:;Il!i><~+_-?][}{1)(|/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$";

/// Speaker + quote pairs paired randomly with the portrait.
const QUOTES: &[(&str, &str)] = &[
    ("-- Mortis", "\"Welcome to the masquerade.\""),
    ("-- Mortis", "\"Do not worry. I will handle the rest.\""),
    ("-- Mortis", "\"Fear not. The world is already woven.\""),
    ("-- Mortis", "\"Behind the mask, every dependency obeys.\""),
    (
        "-- Mortis",
        "\"A puppet never falters when the strings hold.\"",
    ),
    ("-- Wakaba Mutsumi", "\"Surface: mortis. Inside: Mutsumi.\""),
    (
        "-- Wakaba Mutsumi",
        "\"I never thought compiling was fun.\"",
    ),
    ("-- Wakaba Mutsumi", "\"...You can take this cucumber.\""),
    ("-- Wakaba Mutsumi", "\"...It built cleanly. That's good.\""),
    (
        "-- Wakaba Mutsumi",
        "\"...I don't say much. The plan speaks for me.\"",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtKind {
    ThroneHalfBlock,
    FaceAscii,
}

impl ArtKind {
    const fn from_index(idx: usize) -> Self {
        if idx.is_multiple_of(2) {
            Self::ThroneHalfBlock
        } else {
            Self::FaceAscii
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedImage {
    width: usize,
    height: usize,
    palette: Vec<[u8; 3]>,
    pixels: Vec<u8>,
}

impl IndexedImage {
    fn pixel(&self, x: usize, y: usize) -> [u8; 3] {
        self.palette[usize::from(self.pixels[y * self.width + x])]
    }
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, &[a, b, c, d]) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let v0 = b64_val(a)?;
        let v1 = b64_val(b)?;
        out.push((v0 << 2) | (v1 >> 4));
        if c == b'=' {
            if d != b'=' || !is_last {
                return None;
            }
        } else {
            let v2 = b64_val(c)?;
            out.push((v1 << 4) | (v2 >> 2));
            if d == b'=' {
                if !is_last {
                    return None;
                }
            } else {
                let v3 = b64_val(d)?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Some(out)
}

fn decode_image(b64: &str) -> Option<IndexedImage> {
    let raw = decode_base64(b64)?;
    if raw.len() < 3 {
        return None;
    }
    let width = usize::from(raw[0]);
    let height = usize::from(raw[1]);
    let palette_len = usize::from(raw[2]);
    if width == 0 || height == 0 || palette_len == 0 {
        return None;
    }
    let pal_end = 3usize.checked_add(palette_len.checked_mul(3)?)?;
    let expected = pal_end.checked_add(width.checked_mul(height)?)?;
    if raw.len() != expected {
        return None;
    }
    let palette = raw[3..pal_end].as_chunks::<3>().0.to_vec();
    let pixels = raw[pal_end..].to_vec();
    if pixels.iter().any(|&idx| usize::from(idx) >= palette_len) {
        return None;
    }
    Some(IndexedImage {
        width,
        height,
        palette,
        pixels,
    })
}

fn render_throne(img: &IndexedImage) -> Vec<String> {
    let bar = "─".repeat(img.width);
    let mut lines = Vec::with_capacity(img.height.div_ceil(2) + 2);
    lines.push(format!("  {GOLD}╭{bar}╮\x1b[0m"));
    for y in (0..img.height).step_by(2) {
        let mut row = String::with_capacity(img.width * 40 + 48);
        row.push_str("  ");
        row.push_str(GOLD);
        row.push('│');
        for x in 0..img.width {
            let [tr, tg, tb] = img.pixel(x, y);
            let [br, bg, bb] = if y + 1 < img.height {
                img.pixel(x, y + 1)
            } else {
                [0, 0, 0]
            };
            let _ = write!(row, "\x1b[38;2;{tr};{tg};{tb}m\x1b[48;2;{br};{bg};{bb}m▀");
        }
        row.push_str("\x1b[0m");
        row.push_str(GOLD);
        row.push_str("│\x1b[0m");
        lines.push(row);
    }
    lines.push(format!("  {GOLD}╰{bar}╯\x1b[0m"));
    lines
}

fn render_ascii(img: &IndexedImage) -> Vec<String> {
    let max_ramp = (RAMP.len() - 1) as f64;
    let mut lines = Vec::with_capacity(img.height);
    for y in 0..img.height {
        let mut row = String::with_capacity(img.width * 20 + 16);
        row.push_str("  ");
        for x in 0..img.width {
            let [r, g, b] = img.pixel(x, y);
            let lum = 0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b);
            let idx = (((lum / 255.0) * max_ramp) as usize).min(RAMP.len() - 1);
            let ch = char::from(RAMP[idx]);
            if ch == ' ' {
                row.push(' ');
            } else {
                let (vr, vg, vb) = if lum > 14.0 {
                    (
                        (f64::from(r) * 1.08 + 6.0).min(255.0) as u8,
                        (f64::from(g) * 1.08 + 6.0).min(255.0) as u8,
                        (f64::from(b) * 1.08 + 6.0).min(255.0) as u8,
                    )
                } else {
                    (r, g, b)
                };
                let _ = write!(row, "\x1b[38;2;{vr};{vg};{vb}m{ch}");
            }
        }
        row.push_str("\x1b[0m");
        lines.push(row);
    }
    lines
}

fn info_lines(version: &str, speaker: &str, quote: &str) -> ([String; 7], usize) {
    let subtitle = "Fast Gentoo Portage frontend in Rust";
    let compat = "Portage 3.0.83 state-compatible";
    let plain_widths = [
        "mortis ".len() + version.chars().count(),
        subtitle.len(),
        0,
        quote.chars().count(),
        speaker.chars().count(),
        0,
        compat.len(),
    ];
    let max_width = plain_widths.into_iter().max().unwrap_or(0);
    let styled = [
        format!("\x1b[1m\x1b[38;2;166;216;190mmortis\x1b[0m \x1b[1m{version}\x1b[0m"),
        format!("\x1b[2m{subtitle}\x1b[0m"),
        String::new(),
        format!("\x1b[38;2;234;198;91m{quote}\x1b[0m"),
        format!("\x1b[2m{speaker}\x1b[0m"),
        String::new(),
        format!("\x1b[2m{compat}\x1b[0m"),
    ];
    (styled, max_width)
}

fn render_banner(version: &str, art: ArtKind, quote_idx: usize, cols: usize) -> String {
    let (art_lines, art_visible_width) = match art {
        ArtKind::ThroneHalfBlock => {
            let Some(img) = decode_image(data::THRONE_B64) else {
                return format!("mortis {version}");
            };
            let width = 2 + 1 + img.width + 1;
            (render_throne(&img), width)
        }
        ArtKind::FaceAscii => {
            let Some(img) = decode_image(data::ASCII_B64) else {
                return format!("mortis {version}");
            };
            let width = 2 + img.width;
            (render_ascii(&img), width)
        }
    };

    if cols < art_visible_width {
        return format!("mortis {version}");
    }

    let (speaker, quote) = QUOTES[quote_idx % QUOTES.len()];
    let (info, max_info_width) = info_lines(version, speaker, quote);

    if cols >= art_visible_width + 3 + max_info_width {
        let top_pad = art_lines.len().saturating_sub(info.len()) / 2;
        let mut out = Vec::with_capacity(art_lines.len());
        for (row_idx, art_row) in art_lines.into_iter().enumerate() {
            let info_row = row_idx
                .checked_sub(top_pad)
                .and_then(|i| info.get(i))
                .map(String::as_str)
                .unwrap_or("");
            if info_row.is_empty() {
                out.push(art_row);
            } else {
                out.push(format!("{art_row}   {info_row}"));
            }
        }
        out.join("\n")
    } else {
        let mut out = Vec::with_capacity(art_lines.len() + 1 + info.len());
        out.extend(art_lines);
        out.push(String::new());
        for line in info {
            if line.is_empty() {
                out.push(String::new());
            } else {
                out.push(format!("  {line}"));
            }
        }
        out.join("\n")
    }
}

/// Renders `mortis --version` output: interactive ANSI artwork + random quote
/// only for long `--version` on an interactive ANSI stdout TTY, and plain
/// `mortis <version>` everywhere else (`-V`, pipes, `--color=never`,
/// `NO_COLOR`, `TERM=dumb`, or narrow terminals).
pub(crate) fn render_version(version: &str, long_flag: bool, color: ColorChoice) -> String {
    if !long_flag || !stdout_interactive_ansi(color) {
        return format!("mortis {version}");
    }
    let art_idx = (RandomState::new().hash_one(1u8) as usize) % 2;
    let quote_idx = (RandomState::new().hash_one(2u8) as usize) % QUOTES.len();
    render_banner(
        version,
        ArtKind::from_index(art_idx),
        quote_idx,
        term_cols(),
    )
}

#[cfg(test)]
mod tests {
    use crate::term::visible_len;

    use super::*;

    #[test]
    fn base64_decoder_handles_valid_padding_and_rejects_malformed() {
        assert_eq!(decode_base64("").as_deref(), Some(b"".as_slice()));
        assert_eq!(decode_base64("Zg==").as_deref(), Some(b"f".as_slice()));
        assert_eq!(decode_base64("Zm8=").as_deref(), Some(b"fo".as_slice()));
        assert_eq!(decode_base64("Zm9v").as_deref(), Some(b"foo".as_slice()));
        assert_eq!(
            decode_base64("Zm9vYmFy").as_deref(),
            Some(b"foobar".as_slice())
        );
        assert_eq!(
            decode_base64("+/8=").as_deref(),
            Some([0xfb, 0xff].as_slice())
        );

        for bad in ["abc", "Zg=a", "Zg==Zm9v", "Zm8=Zm9v", "!!!!", "Zm9\n"] {
            assert_eq!(decode_base64(bad), None, "expected None for {bad:?}");
        }
        // Truncated header / mismatched pixel length / out-of-range palette index.
        assert_eq!(decode_image("AA=="), None);
        assert_eq!(decode_image("AQEBAAAA"), None); // 1x1 pal=1 needs 3+3+1=7 bytes
    }

    #[test]
    fn embedded_art_blobs_decode_to_exact_dimensions() {
        let throne = decode_image(data::THRONE_B64).expect("throne blob decodes");
        assert_eq!(throne.width, 60);
        assert_eq!(throne.height, 64);
        assert_eq!(throne.palette.len(), 192);
        assert_eq!(throne.pixels.len(), 60 * 64);

        let ascii = decode_image(data::ASCII_B64).expect("ascii blob decodes");
        assert_eq!(ascii.width, 56);
        assert_eq!(ascii.height, 29);
        assert_eq!(ascii.palette.len(), 184);
        assert_eq!(ascii.pixels.len(), 56 * 29);
    }

    #[test]
    fn every_art_and_quote_renders_side_by_side_stacked_and_narrow_cleanly() {
        let ver = "0.3.0";
        for art_idx in 0..2 {
            let art = ArtKind::from_index(art_idx);
            let (expected_art_rows, art_w) = match art {
                ArtKind::ThroneHalfBlock => (34, 64),
                ArtKind::FaceAscii => (29, 58),
            };
            for (quote_idx, &(speaker, quote)) in QUOTES.iter().enumerate() {
                // Side-by-side (`cols = 130`): vertically centered info beside art.
                let wide = render_banner(ver, art, quote_idx, 130);
                let wide_lines: Vec<&str> = wide.lines().collect();
                assert_eq!(wide_lines.len(), expected_art_rows);
                for line in &wide_lines {
                    assert!(
                        visible_len(line) <= 130,
                        "wide overflow ({} > 130) for ({art_idx}, {quote_idx})",
                        visible_len(line)
                    );
                    assert!(line.ends_with("\x1b[0m"), "unterminated ANSI: {line:?}");
                }
                assert!(wide.contains(ver) && wide.contains(quote) && wide.contains(speaker));
                assert!(wide.contains("Fast Gentoo Portage frontend in Rust"));
                assert!(wide.contains("Portage 3.0.83 state-compatible"));
                if art == ArtKind::ThroneHalfBlock {
                    assert!(wide.contains('╭') && wide.contains('╯') && wide.contains('▀'));
                }

                // Stacked (`cols = 70`): art rows, blank line, 7 indented info rows.
                let stacked = render_banner(ver, art, quote_idx, 70);
                let stacked_lines: Vec<&str> = stacked.lines().collect();
                assert_eq!(stacked_lines.len(), expected_art_rows + 1 + 7);
                assert!(stacked_lines[expected_art_rows].is_empty());
                assert!(stacked_lines[expected_art_rows + 1].starts_with("  "));
                for line in &stacked_lines {
                    assert!(
                        visible_len(line) <= 70,
                        "stacked overflow ({} > 70) for ({art_idx}, {quote_idx})",
                        visible_len(line)
                    );
                }
                assert!(stacked.contains(quote) && stacked.contains(speaker));

                // Narrow fallback (`cols = 40`): exact plain text, zero ESC bytes.
                let narrow = render_banner(ver, art, quote_idx, 40);
                assert_eq!(narrow, "mortis 0.3.0");
                assert!(!narrow.contains('\x1b'));
            }

            // Boundary widths around `art_w`: `art_w - 1` falls back, `art_w` stacks.
            assert_eq!(render_banner(ver, art, 0, art_w - 1), "mortis 0.3.0");
            assert!(render_banner(ver, art, 0, art_w).contains('\x1b'));
        }
    }

    #[test]
    fn short_flag_and_color_never_always_emit_plain_version() {
        for choice in [ColorChoice::Auto, ColorChoice::Always, ColorChoice::Never] {
            let short = render_version("0.3.0", false, choice);
            assert_eq!(short, "mortis 0.3.0");
            assert!(!short.contains('\x1b'));
        }
        let never = render_version("0.3.0", true, ColorChoice::Never);
        assert_eq!(never, "mortis 0.3.0");
        assert!(!never.contains('\x1b'));
    }
}
