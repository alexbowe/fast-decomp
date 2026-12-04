//! NUL-terminated strings in the data sections of an image.
//!
//! One linear pass over the file-backed bytes of every read-only and initialised data section
//! finds the *runs*: maximal sequences of text characters that end with a terminator.
//!
//! - **UTF-8** (ASCII included): printable ASCII, tab, newline, carriage return, and valid UTF-8
//!   sequences of characters from U+00A0 up that are not control characters; terminated by a 0
//!   byte. A run is recorded when it has at least [`MIN_RUN`] bytes.
//! - **UTF-16LE** (Windows): 2-byte units at even addresses holding printable ASCII, tab,
//!   newline, carriage return or Latin-1 letters and signs (U+00A0..U+00FF); terminated by a 0
//!   unit; at least [`MIN_RUN`] units. Wider characters are not accepted: most random 16-bit
//!   values are valid CJK characters.
//!
//! Runs longer than [`MAX_RUN`] bytes are not recorded. A run is *plausible* text (what the
//! index lists when no code references it) when, besides its length, it has an ASCII letter and
//! at least half of its characters are letters, digits or spaces. A string that code references
//! needs only to be a run (or a suffix of one) of at least [`MIN_REFERENCED`] characters.

use fd_image::SectionKind;
use rayon::prelude::*;

use crate::view::View;

/// Shortest run recorded, in bytes (UTF-8) or units (UTF-16).
pub const MIN_RUN: u32 = 4;
/// Shortest referenced string, in characters.
pub const MIN_REFERENCED: u32 = 2;
/// Longest run recorded, in bytes.
pub const MAX_RUN: u32 = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[repr(u8)]
pub enum Encoding {
    Utf8,
    Utf16,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf8 => "utf8",
            Encoding::Utf16 => "utf16",
        }
    }

    /// Bytes per code unit.
    pub fn unit(self) -> u32 {
        match self {
            Encoding::Utf8 => 1,
            Encoding::Utf16 => 2,
        }
    }
}

/// A run: `len` bytes of text at `va` (the terminator not counted).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Run {
    pub va: u64,
    pub len: u32,
    pub encoding: Encoding,
}

impl Run {
    pub fn end(&self) -> u64 {
        self.va + u64::from(self.len)
    }
}

/// Every run of the view's data sections, sorted by address (UTF-8 before UTF-16 at one address).
pub fn scan(view: &View<'_>) -> Vec<Run> {
    // Pieces of about `CHUNK` bytes, cut right after a terminator, where both scans are in their
    // initial state: the pieces are scanned in parallel with the result of one sequential pass.
    let mut pieces: Vec<(u64, &[u8], Encoding)> = Vec::new();
    for section in
        view.sections().iter().filter(|s| matches!(s.kind, SectionKind::ReadOnlyData | SectionKind::Data))
    {
        let bytes = view.bytes_from(section.va);
        let bytes = &bytes[..bytes.len().min(section.size as usize)];
        for encoding in [Encoding::Utf8, Encoding::Utf16] {
            let mut start = 0;
            while start < bytes.len() {
                let end = piece_end(section.va, bytes, start, encoding);
                pieces.push((section.va + start as u64, &bytes[start..end], encoding));
                start = end;
            }
        }
    }
    let mut runs: Vec<Run> = pieces
        .par_iter()
        .flat_map_iter(|&(va, bytes, encoding)| {
            let mut out = Vec::new();
            match encoding {
                Encoding::Utf8 => utf8_runs(va, bytes, &mut out),
                Encoding::Utf16 => utf16_runs(va, bytes, &mut out),
            }
            out
        })
        .collect();
    runs.sort_unstable_by_key(|r| (r.va, r.encoding));
    runs
}

/// Bytes per piece of a parallel scan, at least.
const CHUNK: usize = 1 << 20;

/// The end of the piece that starts at `start`: just after the first terminator from
/// `start + CHUNK` on (a 0 byte; for UTF-16 a 0 unit at an even address), else the end.
fn piece_end(base: u64, bytes: &[u8], start: usize, encoding: Encoding) -> usize {
    let from = start.saturating_add(CHUNK);
    if from >= bytes.len() {
        return bytes.len();
    }
    match encoding {
        Encoding::Utf8 => bytes[from..].iter().position(|&b| b == 0).map_or(bytes.len(), |i| from + i + 1),
        Encoding::Utf16 => {
            // Units are at even addresses.
            let mut i = from + ((base as usize + from) & 1);
            while i + 1 < bytes.len() {
                if bytes[i] == 0 && bytes[i + 1] == 0 {
                    return i + 2;
                }
                i += 2;
            }
            bytes.len()
        }
    }
}

/// The length of the UTF-8 text character at the start of `bytes`, if it is one.
pub fn utf8_char(bytes: &[u8]) -> Option<usize> {
    let &first = bytes.first()?;
    let n = match first {
        b'\t' | b'\n' | b'\r' | 0x20..=0x7e => return Some(1),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(bytes.get(..n)?).ok()?.chars().next()?;
    (!c.is_control()).then_some(n)
}

pub(crate) fn utf16_unit(unit: u16) -> bool {
    matches!(unit, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0xff)
}

fn utf8_runs(base: u64, bytes: &[u8], out: &mut Vec<Run>) {
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0 {
            let len = i - start;
            if len >= MIN_RUN as usize && len <= MAX_RUN as usize {
                out.push(Run { va: base + start as u64, len: len as u32, encoding: Encoding::Utf8 });
            }
            i += 1;
            start = i;
            continue;
        }
        match utf8_char(&bytes[i..]) {
            Some(n) => i += n,
            None => {
                i += 1;
                start = i;
            }
        }
    }
}

fn utf16_runs(base: u64, bytes: &[u8], out: &mut Vec<Run>) {
    // Units at even addresses.
    let skip = (base % 2) as usize;
    let Some(bytes) = bytes.get(skip..) else { return };
    let base = base + skip as u64;
    let mut start = 0usize;
    for (k, &pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            let units = k - start;
            if units >= MIN_RUN as usize && units * 2 <= MAX_RUN as usize {
                out.push(Run {
                    va: base + 2 * start as u64,
                    len: 2 * units as u32,
                    encoding: Encoding::Utf16,
                });
            }
            start = k + 1;
        } else if !utf16_unit(unit) {
            start = k + 1;
        }
    }
}

/// The characters of a run's text (UTF-16 units as Latin-1 / ASCII characters; text that is
/// not valid UTF-8 has none).
pub fn chars(text: &[u8], encoding: Encoding) -> Chars<'_> {
    match encoding {
        Encoding::Utf8 => Chars::Utf8(std::str::from_utf8(text).unwrap_or("").chars()),
        Encoding::Utf16 => Chars::Utf16(text.as_chunks::<2>().0.iter()),
    }
}

/// See [`chars`].
pub enum Chars<'a> {
    Utf8(std::str::Chars<'a>),
    Utf16(std::slice::Iter<'a, [u8; 2]>),
}

impl Iterator for Chars<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        match self {
            Chars::Utf8(chars) => chars.next(),
            Chars::Utf16(units) => {
                let &pair = units.next()?;
                Some(char::from_u32(u32::from(u16::from_le_bytes(pair))).unwrap_or('?'))
            }
        }
    }
}

/// Whether a run nobody references is listed as text (see the module documentation).
pub fn plausible(text: &[u8], encoding: Encoding) -> bool {
    let (mut total, mut good, mut letter) = (0u32, 0u32, false);
    for c in chars(text, encoding) {
        total += 1;
        letter |= c.is_ascii_alphabetic();
        if c.is_alphanumeric() || c == ' ' {
            good += 1;
        }
    }
    total >= MIN_RUN && letter && 2 * good >= total
}

/// The run that contains `va` (its start or a later character), if any: `runs` sorted as
/// [`scan`] returns them.
pub fn run_containing(runs: &[Run], va: u64) -> Option<&Run> {
    // (The emitter asks about every pointer-sized constant: most lie outside the runs' span.)
    let i = match (runs.first(), runs.last()) {
        (Some(first), _) if va < first.va => return None,
        (_, Some(last)) if va >= last.va => runs.len(),
        _ => runs.partition_point(|r| r.va <= va),
    };
    // UTF-8 and UTF-16 runs never overlap each other at more than their edges in practice, but
    // a few steps back cover a UTF-8 run inside the span of a UTF-16 one.
    runs[..i]
        .iter()
        .rev()
        .take(4)
        .find(|r| va < r.end() && (va - r.va).is_multiple_of(u64::from(r.encoding.unit())))
}

#[cfg(test)]
mod tests {
    use fd_image::Perm;

    use super::*;

    fn runs_of(bytes: &[u8]) -> Vec<(u64, u32, Encoding)> {
        let view = View::new(0).with_region(0x1000, bytes.len() as u64, bytes, Perm::R).with_section(
            ".rodata",
            0x1000,
            bytes.len() as u64,
            SectionKind::ReadOnlyData,
        );
        scan(&view).into_iter().map(|r| (r.va, r.len, r.encoding)).collect()
    }

    #[test]
    fn utf8_runs_end_at_a_nul() {
        let bytes = b"\x01\x02hello\0abc\0caf\xc3\xa9 au lait\0\xff\xfeworld!\0unterminated";
        assert_eq!(
            runs_of(bytes),
            vec![(0x1002, 5, Encoding::Utf8), (0x100c, 13, Encoding::Utf8), (0x101c, 6, Encoding::Utf8)]
        );
    }

    #[test]
    fn invalid_utf8_and_control_characters_break_runs() {
        // An overlong encoding, a lone continuation byte, a C1 control (U+0085), DEL.
        let bytes = b"ab\xc0\xafcdef\0gh\x80ijkl\0mn\xc2\x85opqr\0st\x7fuvwx\0";
        assert_eq!(
            runs_of(bytes),
            vec![
                (0x1004, 4, Encoding::Utf8),
                (0x100c, 4, Encoding::Utf8),
                (0x1015, 4, Encoding::Utf8),
                (0x101d, 4, Encoding::Utf8)
            ]
        );
    }

    #[test]
    fn utf16_runs_are_even_and_latin() {
        let mut bytes = vec![0u8, 0];
        bytes.extend("Hello".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend([0, 0]);
        // A CJK character ends a run: too many random values would pass.
        bytes.extend("ab\u{4e2d}cdef".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend([0, 0]);
        assert_eq!(runs_of(&bytes), vec![(0x1002, 10, Encoding::Utf16), (0x1014, 8, Encoding::Utf16)]);
    }

    #[test]
    fn pieces_give_the_runs_of_one_pass() {
        // Several megabytes of text, binary noise and wide strings: the parallel pieces must
        // find exactly what one sequential pass finds.
        let mut bytes = Vec::new();
        let mut state = 0x1234_5678u64;
        while bytes.len() < 3 * CHUNK + 1000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            match state >> 61 {
                0 | 1 => bytes.extend_from_slice(b"some text\0"),
                2 => bytes.extend("wide".encode_utf16().flat_map(u16::to_le_bytes).chain([0, 0])),
                3 => bytes.extend_from_slice("caf\u{e9}\u{2192}".as_bytes()),
                _ => bytes.push((state >> 13) as u8),
            }
        }
        let base = 0x1001;
        let view = View::new(0).with_region(base, bytes.len() as u64, &bytes, Perm::R).with_section(
            ".rodata",
            base,
            bytes.len() as u64,
            SectionKind::ReadOnlyData,
        );
        let mut sequential = Vec::new();
        utf8_runs(base, &bytes, &mut sequential);
        utf16_runs(base, &bytes, &mut sequential);
        sequential.sort_unstable_by_key(|r| (r.va, r.encoding));
        let parallel = scan(&view);
        assert!(parallel.len() > 1000);
        assert_eq!(parallel, sequential);
    }

    #[test]
    fn plausibility() {
        assert!(plausible(b"player_health", Encoding::Utf8));
        assert!(plausible(b"%d items", Encoding::Utf8));
        assert!(plausible("caf\u{e9}".as_bytes(), Encoding::Utf8));
        assert!(!plausible(b"@@@@", Encoding::Utf8), "no letter");
        assert!(!plausible(b"a!#$%^&*", Encoding::Utf8), "mostly punctuation");
        assert!(!plausible(b"abc", Encoding::Utf8), "too short");
        let wide: Vec<u8> = "Open".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(plausible(&wide, Encoding::Utf16));
    }

    #[test]
    fn suffixes_are_found_in_their_run() {
        let runs = [
            Run { va: 0x10, len: 6, encoding: Encoding::Utf8 },
            Run { va: 0x20, len: 8, encoding: Encoding::Utf16 },
        ];
        assert_eq!(run_containing(&runs, 0x12).map(|r| r.va), Some(0x10));
        assert_eq!(run_containing(&runs, 0x16), None, "the terminator");
        assert_eq!(run_containing(&runs, 0x22).map(|r| r.va), Some(0x20));
        assert_eq!(run_containing(&runs, 0x23), None, "inside a unit");
        assert_eq!(run_containing(&runs, 0x0f), None);
    }
}
