//! `removeWhitespace`: every Unicode whitespace character is dropped.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/remove_whitespace.go:12-25`, which calls Go's
//! `strings.Map` with `unicode.IsSpace`; see `NOTICE` (D24).
//!
//! `strings.Map` reads an invalid byte as `U+FFFD` and writes `U+FFFD` for it once it builds an output, so the
//! output holds `U+FFFD` where the input held invalid bytes, and Coraza's flag is not set for that alone.

use super::Transformed;
use super::go::map_runes;

/// Coraza's `removeWhitespace`: the flag is set when a whitespace character was dropped (`:15-18`).
pub(super) fn remove_whitespace(input: &[u8]) -> Transformed<'_> {
    let mut changed = false;
    // `unicode.IsSpace` (go1.26.1 `unicode/graphic.go:128`) is Unicode's `White_Space`, as `char::is_whitespace`.
    let value = map_runes(input, |rune| {
        if rune.is_whitespace() {
            changed = true;
            None
        } else {
            Some(rune)
        }
    });
    Transformed { value, changed }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = remove_whitespace(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn drops_ascii_and_unicode_whitespace() {
        assert_eq!(run(b" a\tb\nc\x0b\x0c\r "), (b"abc".to_vec(), true));
        assert_eq!(
            run("a\u{85}\u{a0}\u{1680}\u{2000}\u{2028}\u{3000}b".as_bytes()),
            (b"ab".to_vec(), true)
        );
    }

    #[test]
    fn no_whitespace_is_borrowed_and_unflagged() {
        let out = remove_whitespace("a\u{fffd}b".as_bytes());
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert!(!out.changed);
    }

    #[test]
    fn an_invalid_byte_becomes_u_fffd_without_the_flag() {
        assert_eq!(run(b"a\xffb"), ("a\u{fffd}b".as_bytes().to_vec(), false));
        assert_eq!(run(b"a \xffb"), ("a\u{fffd}b".as_bytes().to_vec(), true));
    }
}
