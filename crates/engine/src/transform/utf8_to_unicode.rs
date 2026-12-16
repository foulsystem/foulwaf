//! `utf8toUnicode`: every non-ASCII character as `%uHHHH`.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/utf8_to_unicode.go:24-66`; see `NOTICE` (D24).
//!
//! Go reads the input with `range`, which yields `U+FFFD` for each invalid byte; [`Runes`] does the same, so an
//! invalid byte comes out as `%ufffd`.

use super::Transformed;
use super::go::{Rewriter, Runes};

/// Lowercase hex digits, as `strconv.AppendUint(res, c, 16)` writes them (`utf8_to_unicode.go:50`).
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Coraza's `utf8ToUnicode` (`utf8_to_unicode.go:24-31`): the flag is set when a rune at or above `0x80` is found,
/// which includes an invalid byte.
pub(super) fn utf8_to_unicode(input: &[u8]) -> Transformed<'_> {
    let mut rewrite = Rewriter::new(input);
    let mut escape = Vec::new();
    for rune in Runes::new(input) {
        let code = u32::from(rune.ch);
        if code < 0x80 {
            continue;
        }
        // `%u`, zero padded to four digits (:45-49), then the digits; `numHexDigits` (:56-66) caps the padding at 4,
        // so a value above `0xffff` has five or six digits.
        escape.clear();
        escape.extend_from_slice(b"%u");
        let digits = match code {
            0..=0xffff => 4_u32,
            0x1_0000..=0xf_ffff => 5,
            _ => 6,
        };
        for place in (0..digits).rev() {
            let nibble = usize::try_from(code >> place.saturating_mul(4) & 0xf).unwrap_or_default();
            escape.push(HEX.get(nibble).copied().unwrap_or(b'0'));
        }
        rewrite.replace(rune.at, rune.end(), &escape);
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = utf8_to_unicode(input);
        (out.value.into_owned(), out.changed)
    }

    /// `utf8_to_unicode_test.go:11-45` (`TestUTF8ToUnicode`): `changed` is `input != want`.
    #[test]
    fn coraza_cases() {
        for (input, want) in [
            ("", ""),
            ("hello world", "hello world"),
            (
                "ハローワールド",
                "%u30cf%u30ed%u30fc%u30ef%u30fc%u30eb%u30c9",
            ),
            (
                "Hello ハローワールド world",
                "Hello %u30cf%u30ed%u30fc%u30ef%u30fc%u30eb%u30c9 world",
            ),
            ("ĤéllŌ wŏrld", "%u0124%u00e9ll%u014c w%u014frld"),
            ("hello\0world", "hello\0world"),
            ("hello 🍺", "hello %u1f37a"),
            // `testdata/utf8toUnicode.json`, first and last cases: the UTF-8 of U+00D0 U+0080 read as Latin-1 text.
            ("\u{d0}\u{80} \u{d0}\u{81}", "%u00d0%u0080 %u00d0%u0081"),
        ] {
            assert_eq!(
                run(input.as_bytes()),
                (want.as_bytes().to_vec(), input != want),
                "{input:?}"
            );
        }
    }

    #[test]
    fn code_points_above_the_bmp_take_five_or_six_digits() {
        assert_eq!(run("\u{ffff}".as_bytes()), (b"%uffff".to_vec(), true));
        assert_eq!(run("\u{10000}".as_bytes()), (b"%u10000".to_vec(), true));
        assert_eq!(run("\u{fffff}".as_bytes()), (b"%ufffff".to_vec(), true));
        assert_eq!(run("\u{100000}".as_bytes()), (b"%u100000".to_vec(), true));
        assert_eq!(run("\u{10ffff}".as_bytes()), (b"%u10ffff".to_vec(), true));
    }

    #[test]
    fn an_invalid_byte_is_the_replacement_character() {
        // Overlong NUL, a surrogate, above U+10FFFF, a truncated sequence, a stray continuation byte: one `%ufffd`
        // per byte.
        assert_eq!(run(b"\xc0\x80"), (b"%ufffd%ufffd".to_vec(), true));
        assert_eq!(run(b"\xed\xa0\x80"), (b"%ufffd%ufffd%ufffd".to_vec(), true));
        assert_eq!(run(b"a\xe2\x82"), (b"a%ufffd%ufffd".to_vec(), true));
        assert_eq!(run(b"\x80"), (b"%ufffd".to_vec(), true));
    }

    #[test]
    fn ascii_is_borrowed_and_leaves_the_flag_unset() {
        let out = utf8_to_unicode(b"plain %u0041 text");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
    }
}
