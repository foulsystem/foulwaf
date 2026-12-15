//! `lowercase`: Go's `strings.ToLower`.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/lowercase.go:10-15` and Go 1.26.1
//! `strings.ToLower` (`strings/strings.go:727`) with `unicode.ToLower` (`unicode/letter.go:279`); see `NOTICE` (D24).
//!
//! Go lowers by rune: a valid UTF-8 sequence takes its simple lowercase mapping and each invalid byte becomes
//! `U+FFFD`, so the output may be longer than the input. ASCII-only input takes a byte path that never fails.

use std::borrow::Cow;
use std::cmp::Ordering;

use super::Transformed;
use super::go::map_runes;
use super::go_case::{LOWER_RANGES, UPPER_LOWER};

/// Coraza's `lowerCase`: the flag is `data != transformedData` (`lowercase.go:14`).
pub(super) fn lowercase(input: &[u8]) -> Transformed<'_> {
    let value = if input.is_ascii() {
        if input.iter().any(u8::is_ascii_uppercase) {
            Cow::Owned(input.to_ascii_lowercase())
        } else {
            Cow::Borrowed(input)
        }
    } else {
        map_runes(input, |rune| Some(simple_lowercase(rune)))
    };
    Transformed::compared(input, value)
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
        // An alternating range starts with an upper case letter: the lower case one is the odd offset.
        lo.saturating_add((code.saturating_sub(lo) & !1) | 1)
    } else {
        code.checked_add_signed(delta).unwrap_or(code)
    };
    char::from_u32(lowered).unwrap_or(rune)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = lowercase(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn ascii_lowers_and_flags() {
        assert_eq!(run(b"AbC-1"), (b"abc-1".to_vec(), true));
        assert_eq!(run(b"abc"), (b"abc".to_vec(), false));
        assert!(matches!(lowercase(b"abc").value, Cow::Borrowed(_)));
    }

    #[test]
    fn unicode_takes_the_simple_mapping() {
        assert_eq!(
            run("\u{c9}\u{130}\u{3a3}".as_bytes()).0,
            "\u{e9}i\u{3c3}".as_bytes()
        );
    }

    #[test]
    fn the_mapping_is_unicode_15_as_in_go() {
        // Alternating pair, a delta range, and a letter Unicode 16 added: Go 1.26 leaves `U+1C89` alone.
        assert_eq!(simple_lowercase('\u{100}'), '\u{101}');
        assert_eq!(simple_lowercase('\u{1c90}'), '\u{10d0}');
        assert_eq!(simple_lowercase('\u{1c89}'), '\u{1c89}');
        assert_eq!(simple_lowercase('\u{10d0}'), '\u{10d0}');
    }

    #[test]
    fn the_table_is_sorted_and_disjoint() {
        assert!(LOWER_RANGES.windows(2).all(|pair| pair[0].1 < pair[1].0));
    }

    #[test]
    fn invalid_bytes_become_replacement_characters_and_flag() {
        assert_eq!(run(b"a\xFFb"), ("a\u{fffd}b".as_bytes().to_vec(), true));
    }
}
