// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pieces of Go's standard library whose behaviour the ports depend on, and the helper that copies on first
//! change.
//!
//! Coraza works on Go strings, which hold arbitrary bytes and are read as UTF-8 by `range` and
//! `unicode/utf8`. Those read each byte of an invalid sequence as `U+FFFD` of width 1. Rust's `str` cannot hold
//! such bytes, so [`Runes`] decodes the way Go does and the ports built on it keep Go's output byte for byte.

use std::borrow::Cow;
use std::cmp::Ordering;

use super::go_case::{LOWER_RANGES, UPPER_LOWER};

/// `U+FFFD`, Go's `utf8.RuneError`: what `range` yields for an invalid byte.
const RUNE_ERROR: char = '\u{FFFD}';

/// One rune of a byte string, as Go's `for i, r := range s` yields it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rune {
    /// Byte offset of the rune in the string (Go's `i`).
    pub(super) at: usize,
    /// The rune; [`RUNE_ERROR`] when `valid` is false.
    pub(super) ch: char,
    /// Bytes the rune takes: 1 for an invalid byte.
    pub(super) width: usize,
    /// False for a byte that does not start a valid UTF-8 encoding: Go reads it as `U+FFFD`, width 1.
    pub(super) valid: bool,
}

impl Rune {
    /// Byte offset just after the rune.
    pub(super) const fn end(self) -> usize {
        self.at.saturating_add(self.width)
    }
}

/// Go's `range` over a string: `utf8.DecodeRuneInString` (go1.26.1 `unicode/utf8/utf8.go:219`) at each step.
#[derive(Clone, Debug)]
pub(super) struct Runes<'input> {
    bytes: &'input [u8],
    at: usize,
}

impl<'input> Runes<'input> {
    pub(super) const fn new(bytes: &'input [u8]) -> Self {
        Self { bytes, at: 0 }
    }
}

impl Runes<'_> {
    /// The next rune that is not a visible ASCII character. Those before it are skipped without being decoded: no
    /// whitespace is one of them (D265).
    pub(super) fn next_not_graphic(&mut self) -> Option<Rune> {
        let rest = self.bytes.get(self.at..)?;
        let skipped = rest.iter().position(|byte| !byte.is_ascii_graphic())?;
        self.at = self.at.saturating_add(skipped);
        self.next()
    }
}

impl Iterator for Runes<'_> {
    type Item = Rune;

    fn next(&mut self) -> Option<Rune> {
        let rest = self.bytes.get(self.at..).filter(|rest| !rest.is_empty())?;
        let at = self.at;
        let rune = match decode(rest) {
            Some((ch, width)) => Rune {
                at,
                ch,
                width,
                valid: true,
            },
            None => Rune {
                at,
                ch: RUNE_ERROR,
                width: 1,
                valid: false,
            },
        };
        self.at = rune.end();
        Some(rune)
    }
}

/// The first rune of `bytes` and its width, or `None` for an empty slice or an invalid encoding (overlong, a
/// surrogate, above `U+10FFFF`, truncated, or a stray continuation byte): Go's `(RuneError, 1)`.
fn decode(bytes: &[u8]) -> Option<(char, usize)> {
    let first = *bytes.first()?;
    if first.is_ascii() {
        return Some((char::from(first), 1));
    }
    let window = bytes.get(..4).unwrap_or(bytes);
    let valid = match str::from_utf8(window) {
        Ok(text) => text,
        Err(error) => str::from_utf8(window.get(..error.valid_up_to())?).ok()?,
    };
    let ch = valid.chars().next()?;
    Some((ch, ch.len_utf8()))
}

/// Copies the input on the first edit and not before, so that an input no edit touches is never copied (D7).
///
/// Edits are given in increasing order and do not overlap.
#[derive(Debug)]
pub(super) struct Rewriter<'input> {
    input: &'input [u8],
    out: Vec<u8>,
    /// Input bytes before this offset are in `out`.
    copied: usize,
    edited: bool,
}

impl<'input> Rewriter<'input> {
    pub(super) const fn new(input: &'input [u8]) -> Self {
        Self {
            input,
            out: Vec::new(),
            copied: 0,
            edited: false,
        }
    }

    /// Replaces `input[from..to]` with `with`.
    pub(super) fn replace(&mut self, from: usize, to: usize, with: &[u8]) {
        self.edited = true;
        self.out
            .extend_from_slice(self.input.get(self.copied..from).unwrap_or_default());
        self.out.extend_from_slice(with);
        self.copied = to;
    }

    /// Whether an edit was made.
    pub(super) const fn edited(&self) -> bool {
        self.edited
    }

    /// The result: the input itself when no edit was made.
    pub(super) fn finish(mut self) -> Cow<'input, [u8]> {
        if !self.edited {
            return Cow::Borrowed(self.input);
        }
        self.out
            .extend_from_slice(self.input.get(self.copied..).unwrap_or_default());
        Cow::Owned(self.out)
    }
}

/// `strings.ToLower` (go1.26.1 `strings/strings.go:727`) of a valid UTF-8 string: each rune takes its simple
/// lowercase mapping; the text itself when no rune changes. `@pm` folds its phrases with it, and [`fold_key`] the keys
/// of collections; `t:lowercase` is ASCII-only since Coraza v3.9.0 (D121).
pub(crate) fn to_lower(text: &str) -> Cow<'_, str> {
    if text.chars().all(|rune| simple_lowercase(rune) == rune) {
        Cow::Borrowed(text)
    } else {
        // Most runes keep their length when lowered, so the text's length holds the copy without reallocating.
        let mut lower = String::with_capacity(text.len());
        lower.extend(text.chars().map(simple_lowercase));
        Cow::Owned(lower)
    }
}

/// `strings.ToLower(string(bytes))`: [`to_lower`] of the bytes read as Go reads them, each invalid *byte* as a
/// `U+FFFD` (Go's `strings.Map` writes one per byte of an invalid sequence, where `String::from_utf8_lossy` writes one
/// per sequence: `\xF0\x9F` is two). That is what a `ToLower` of Coraza's request values gives (the media types,
/// parameters and charsets of a multipart body), and two names that differ only in their invalid bytes are the same
/// when they have as many. The bytes themselves when no rune changes and all are valid.
pub(crate) fn to_lower_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return match to_lower(text) {
            Cow::Borrowed(_) => Cow::Borrowed(bytes),
            Cow::Owned(lower) => Cow::Owned(lower.into_bytes()),
        };
    }
    let mut lower = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        lower.push_str(&to_lower(chunk.valid()));
        lower.extend(chunk.invalid().iter().map(|_| '\u{FFFD}'));
    }
    Cow::Owned(lower.into_bytes())
}

/// A collection key as Coraza folds it (`coraza v3.9.0:internal/strings/strings.go:145-159`, `ToLower`; `d7a2a1da`):
/// [`to_lower`] when it is valid UTF-8, its ASCII letters only otherwise, so different undecodable bytes stay apart.
pub(crate) fn fold_key(key: &[u8]) -> Cow<'_, [u8]> {
    match std::str::from_utf8(key) {
        Ok(text) => match to_lower(text) {
            Cow::Borrowed(_) => Cow::Borrowed(key),
            Cow::Owned(lower) => Cow::Owned(lower.into_bytes()),
        },
        Err(_) => super::Transformation::Lowercase.apply(key).value,
    }
}

/// `unicode.ToLower` (go1.26.1 `unicode/letter.go:279-287`): the simple case mapping, one rune to one rune, from Go's
/// own tables: Rust's are of a newer Unicode version (`U+1C89` lowers in Rust and not in Go).
fn simple_lowercase(rune: char) -> char {
    if rune.is_ascii() {
        return rune.to_ascii_lowercase();
    }
    let code = u32::from(rune);
    // `lookupCaseRange` (`letter.go:211-228`): a binary search over the ranges.
    let found = LOWER_RANGES.binary_search_by(|&(lo, hi, _)| {
        if code < lo {
            Ordering::Greater
        } else if code > hi {
            Ordering::Less
        } else {
            Ordering::Equal
        }
    });
    let Some(&(lo, _, delta)) = found.ok().and_then(|index| LOWER_RANGES.get(index)) else {
        return rune;
    };
    // `convertCase` for `LowerCase` (`letter.go:231-247`).
    let lowered = if delta == UPPER_LOWER {
        // An alternating range starts with an upper case letter: an even offset is upper case, the next its lower.
        if code.saturating_sub(lo).is_multiple_of(2) {
            code.saturating_add(1)
        } else {
            code
        }
    } else {
        code.checked_add_signed(delta).unwrap_or(code)
    };
    char::from_u32(lowered).unwrap_or(rune)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runes(bytes: &[u8]) -> Vec<(usize, char, usize, bool)> {
        Runes::new(bytes)
            .map(|r| (r.at, r.ch, r.width, r.valid))
            .collect()
    }

    #[test]
    fn invalid_bytes_are_one_rune_error_each() {
        // A truncated three-byte sequence, a surrogate (`ED A0 80`), an overlong NUL (`C0 80`), a stray
        // continuation byte: Go reads each byte as `U+FFFD`, width 1.
        for bytes in [
            &b"\xE2\x82"[..],
            b"\xED\xA0\x80",
            b"\xC0\x80",
            b"\x80",
            b"\xF4\x90\x80\x80",
        ] {
            let all = runes(bytes);
            assert_eq!(all.len(), bytes.len(), "{bytes:?}");
            assert!(
                all.iter()
                    .all(|&(_, ch, w, valid)| ch == '\u{FFFD}' && w == 1 && !valid)
            );
        }
    }

    #[test]
    fn a_valid_encoding_keeps_its_width() {
        assert_eq!(
            runes("a\u{e9}\u{20ac}\u{1f600}\u{fffd}".as_bytes()),
            [
                (0, 'a', 1, true),
                (1, '\u{e9}', 2, true),
                (3, '\u{20ac}', 3, true),
                (6, '\u{1f600}', 4, true),
                (10, '\u{fffd}', 3, true),
            ]
        );
    }

    #[test]
    fn rewriter_copies_on_the_first_edit() {
        let untouched = Rewriter::new(b"abc");
        assert!(matches!(untouched.finish(), Cow::Borrowed(b"abc")));
        let mut rewrite = Rewriter::new(b"a-b-c");
        rewrite.replace(1, 2, b"");
        rewrite.replace(3, 4, b"++");
        assert!(rewrite.edited());
        assert_eq!(rewrite.finish().as_ref(), b"ab++c");
    }

    #[test]
    fn to_lower_takes_the_simple_mapping() {
        assert_eq!(to_lower("AbC-\u{c9}\u{130}\u{3a3}"), "abc-\u{e9}i\u{3c3}");
        assert!(matches!(to_lower("abc-\u{e9}"), Cow::Borrowed(_)));
    }

    /// Go's `strings.Map` writes a `U+FFFD` for each invalid byte; `from_utf8_lossy` writes one for a whole sequence.
    #[test]
    fn to_lower_bytes_replaces_each_invalid_byte() {
        assert_eq!(
            &*to_lower_bytes(b"N\xf0\x9f"),
            "n\u{fffd}\u{fffd}".as_bytes()
        );
        assert_eq!(
            &*to_lower_bytes(b"n\xff\xff"),
            "n\u{fffd}\u{fffd}".as_bytes()
        );
        assert_eq!(&*to_lower_bytes(b"n\xf0"), "n\u{fffd}".as_bytes());
        assert_eq!(
            &*to_lower_bytes(b"\xc3\x89\xff"),
            "\u{e9}\u{fffd}".as_bytes()
        );
        assert!(matches!(to_lower_bytes(b"abc"), Cow::Borrowed(_)));
        assert!(matches!(to_lower_bytes(b""), Cow::Borrowed(_)));
    }

    /// `coraza v3.9.0:internal/strings/tolower_test.go` (`TestToLower`).
    #[test]
    fn a_key_folds_by_unicode_when_valid_and_by_ascii_otherwise() {
        let rows: [(&[u8], &[u8]); 6] = [
            (b"ARGS", b"args"),
            (b"\xc9\xe9", b"\xc9\xe9"),
            (b"\xeb\xee\xe3\xe8\xed", b"\xeb\xee\xe3\xe8\xed"),
            (b"Caf\xe9", b"caf\xe9"),
            ("\u{c9}".as_bytes(), "\u{e9}".as_bytes()),
            (b"", b""),
        ];
        for (key, want) in rows {
            assert_eq!(&*fold_key(key), want, "{key:?}");
        }
        assert_ne!(
            fold_key(b"\xeb\xee\xe3\xe8\xed"),
            fold_key(b"\xf2\xe5\xea\xf1\xf2")
        );
        assert!(matches!(
            fold_key("args-\u{e9}".as_bytes()),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn the_mapping_is_unicode_15_as_in_go() {
        // Alternating pair, a delta range, and a letter Unicode 16 added: Go 1.26 leaves `U+1C89` alone.
        assert_eq!(simple_lowercase('\u{100}'), '\u{101}');
        assert_eq!(simple_lowercase('\u{101}'), '\u{101}');
        assert_eq!(simple_lowercase('\u{102}'), '\u{103}');
        assert_eq!(simple_lowercase('\u{1c90}'), '\u{10d0}');
        assert_eq!(simple_lowercase('\u{1c89}'), '\u{1c89}');
        assert_eq!(simple_lowercase('\u{10d0}'), '\u{10d0}');
    }

    #[test]
    fn the_table_is_sorted_and_disjoint() {
        assert!(LOWER_RANGES.windows(2).all(|pair| pair[0].1 < pair[1].0));
    }
}
