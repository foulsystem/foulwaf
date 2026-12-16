//! `cssDecode`: CSS escapes.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/css_decode.go:13-132`; see `NOTICE` (D24).
//!
//! Go writes the output into a new buffer; here the decoded bytes are the edits of a [`Rewriter`], so the bytes
//! between escapes are copied once, and not at all when the input holds no backslash.

use super::go::Rewriter;
use super::{Transformed, hex_nibble};

/// Coraza's `cssDecode` (`css_decode.go:13-20`): the flag is set whenever the input holds a backslash, whether or not
/// an escape follows it (the Go `TODO` at `:15-16`).
pub(super) fn css_decode(input: &[u8]) -> Transformed<'_> {
    let Some(pos) = input.iter().position(|&byte| byte == b'\\') else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut i = pos;
    while let Some(&byte) = input.get(i) {
        i = if byte == b'\\' {
            escape(input, i, &mut rewrite)
        } else {
            i.saturating_add(1)
        };
    }
    Transformed {
        value: rewrite.finish(),
        changed: true,
    }
}

/// The backslash at `backslash` (`css_decode.go:35-104`): decodes what follows it into `rewrite`. Returns where to
/// go on.
fn escape(input: &[u8], backslash: usize, rewrite: &mut Rewriter<'_>) -> usize {
    // The backslash is not needed (:38).
    let first = backslash.saturating_add(1);
    let Some(&next) = input.get(first) else {
        // No characters after the backslash: it is dropped, "continuation to nothing" (:99-104).
        rewrite.replace(backslash, first, b"");
        return first;
    };

    // One to six hex digits (:40-44).
    let digits = input
        .get(first..)
        .unwrap_or_default()
        .iter()
        .take(6)
        .take_while(|&&byte| hex_nibble(byte).is_some())
        .count();
    if digits > 0 {
        let code = input
            .get(first..first.saturating_add(digits))
            .unwrap_or_default()
            .iter()
            .filter_map(|&digit| hex_nibble(digit))
            .fold(0_u32, |code, nibble| code << 4 | u32::from(nibble));
        // A zero code point is invalid and becomes U+FFFD (:66-68); so does a surrogate or a value above U+10FFFF,
        // which `utf8.EncodeRune` turns into `utf8.RuneError` (:77-78).
        let code = if code == 0 { 0xFFFD } else { code };
        // Full width ASCII (U+FF01-U+FF5E) folds to `!`-`~` (:73-75).
        let code = if (0xff01..=0xff5e).contains(&code) {
            code.saturating_sub(0xfee0)
        } else {
            code
        };
        let decoded = char::from_u32(code).unwrap_or('\u{FFFD}');
        let mut end = first.saturating_add(digits);
        // A single whitespace after a hex escape is ignored (:81-84).
        if input.get(end).copied().is_some_and(is_space) {
            end = end.saturating_add(1);
        }
        rewrite.replace(backslash, end, decoded.encode_utf8(&mut [0; 4]).as_bytes());
        return end;
    }

    let end = first.saturating_add(1);
    if next == b'\n' {
        // A newline after the backslash is ignored (:88-91).
        rewrite.replace(backslash, end, b"");
    } else {
        // Neither a hex digit nor a newline: the character stands without the backslash (:92-97).
        rewrite.replace(backslash, end, &[next]);
    }
    end
}

/// Coraza's `isspace` (`css_decode.go:129-132`): the six of C's `isspace`.
const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\x0c' | b'\n' | b'\t' | b'\r' | b'\x0b')
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = css_decode(input);
        (out.value.into_owned(), out.changed)
    }

    /// `css_decode_test.go:12-60` (`TestCSSDecode`) and `testdata/cssDecode.json`.
    #[test]
    fn coraza_cases() {
        for (input, want) in [
            (&b""[..], String::new()),
            (b"Test\0Case", "Test\0Case".to_owned()),
            (
                b"test\\a\\b\\f\\n\\r\\t\\v\\?\\'\\\"\\\0\\12\\123\\1234\\12345\\123456\\ff01\\ff5e\\\n\\\0  string",
                "test\n\u{b}\u{f}nrtv?'\"\0\u{12}\u{123}\u{1234}\u{12345}\u{FFFD}!~\0  string".to_owned(),
            ),
            (b"caf\\e9", "caf\u{e9}".to_owned()),
            (b"\\123", "\u{123}".to_owned()),
            (b"\\12345", "\u{12345}".to_owned()),
            (b"\\123456", "\u{FFFD}".to_owned()),
            (b"\\0", "\u{FFFD}".to_owned()),
            (b"\\000000", "\u{FFFD}".to_owned()),
            (b"test\\", "test".to_owned()),
            (
                b"\\1A\\1 A\\1234567\\123456 7\\1x\\1 x",
                "\u{1a}\u{1}A\u{FFFD}7\u{FFFD}7\u{1}x\u{1}x".to_owned(),
            ),
        ] {
            assert_eq!(
                run(input),
                (want.clone().into_bytes(), input != want.as_bytes()),
                "{input:?}"
            );
        }
    }

    #[test]
    fn the_flag_is_set_by_any_backslash_even_one_that_decodes_to_itself() {
        // `\\` is "backslash, then a backslash that stands": the output is the input minus one backslash, so this
        // one differs; a lone trailing backslash is dropped. Neither could leave the flag unset (:17).
        assert_eq!(run(b"\\\\"), (b"\\".to_vec(), true));
        let out = css_decode(b"abc");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(b"abc")));
    }

    #[test]
    fn surrogates_and_out_of_range_values_are_the_replacement_character() {
        for input in [&b"\\d800"[..], b"\\dfff", b"\\110000", b"\\ffffff"] {
            assert_eq!(
                run(input),
                ("\u{FFFD}".as_bytes().to_vec(), true),
                "{input:?}"
            );
        }
        assert_eq!(run(b"\\10ffff"), ("\u{10FFFF}".as_bytes().to_vec(), true));
    }

    #[test]
    fn full_width_ascii_folds_between_ff01_and_ff5e_only() {
        assert_eq!(run(b"\\ff00"), ("\u{ff00}".as_bytes().to_vec(), true));
        assert_eq!(run(b"\\ff01"), (b"!".to_vec(), true));
        assert_eq!(run(b"\\ff5e"), (b"~".to_vec(), true));
        assert_eq!(run(b"\\ff5f"), ("\u{ff5f}".as_bytes().to_vec(), true));
    }

    #[test]
    fn one_whitespace_after_a_hex_escape_is_swallowed() {
        assert_eq!(run(b"\\41 B"), (b"AB".to_vec(), true));
        assert_eq!(run(b"\\41  B"), (b"A B".to_vec(), true));
        assert_eq!(run(b"\\41\r\nB"), (b"A\nB".to_vec(), true));
        assert_eq!(run(b"\\41\x0bB"), (b"AB".to_vec(), true));
        // A non-hex character is not swallowed, and a seventh hex digit is text.
        assert_eq!(run(b"\\41zB"), (b"AzB".to_vec(), true));
        assert_eq!(run(b"\\0000411"), (b"A1".to_vec(), true));
    }
}
