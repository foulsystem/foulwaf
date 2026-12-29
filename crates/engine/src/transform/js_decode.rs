// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `jsDecode`: JavaScript escapes.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/js_decode.go:13-197`; see `NOTICE` (D24).
//!
//! Go decodes in place into a copy of the input; here the decoded bytes are the edits of a [`Rewriter`], so the
//! bytes between escapes are copied once, and not at all when no escape decodes. What decodes is the same as in Go,
//! down to the `\` that stays when nothing follows it.

use std::num::NonZeroUsize;

use super::go::Rewriter;
use super::octal::{is_octal, octal_low_byte};
use super::{Transformed, hex_nibble};
use crate::step::{FOUR, ONE, SIX, TWO};

/// Coraza's `jsDecode` (`js_decode.go:13-21`): the flag is set when an escape decoded (`:46-150`). A backslash with
/// nothing after it stays (`:152-158`) and leaves the flag unset.
pub(super) fn js_decode(input: &[u8]) -> Transformed<'_> {
    let Some(pos) = input.iter().position(|&byte| byte == b'\\') else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut i = pos;
    while let Some(&byte) = input.get(i) {
        let len = if byte == b'\\' {
            escape(input, i, &mut rewrite)
        } else {
            ONE
        };
        i = i.saturating_add(len.get());
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

/// The backslash at `i` (`js_decode.go:33-159`): decodes the escape after it into `rewrite`, in the order of Go's
/// `switch`. Returns how many bytes it consumed.
fn escape(input: &[u8], i: usize, rewrite: &mut Rewriter<'_>) -> NonZeroUsize {
    let at = |offset: usize| input.get(i.saturating_add(offset)).copied();
    let after = |len: usize| i.saturating_add(len);
    let end = |len: NonZeroUsize| after(len.get());

    // `\u{H...H}` (:39-41, :45-69): `i+2 < inputLen` is "the byte at i+2 exists".
    if at(1) == Some(b'u') && at(2) == Some(b'{') {
        let digits = extended_unicode_escape_len(input, after(3));
        if digits > 0 {
            let code = input
                .get(after(3)..after(3).saturating_add(digits))
                .unwrap_or_default()
                .iter()
                .filter_map(|&digit| hex_nibble(digit))
                .fold(0_u32, |code, nibble| {
                    (code << 4).saturating_add(u32::from(nibble))
                });
            // The lower byte only (:60), plus 0x20 for full width ASCII (U+FF01-U+FF5E, :64-66), checked on the
            // whole value so that `\u{0ff01}` folds like `\u{ff01}`.
            let low = u8::try_from(code & 0xff).unwrap_or_default();
            let decoded = if (0xff01..=0xff5e).contains(&code) {
                low.saturating_add(0x20)
            } else {
                low
            };
            // '\', 'u', '{', the digits and '}' (:69).
            let len = FOUR.saturating_add(digits);
            rewrite.replace(i, end(len), &[decoded]);
            return len;
        }
    }

    // `\uHHHH` (:71-85): `i+5 < inputLen` is "the byte at i+5 exists".
    if at(1) == Some(b'u')
        && let (Some(h2), Some(h3), Some(h4), Some(h5)) = (
            at(2).and_then(hex_nibble),
            at(3).and_then(hex_nibble),
            at(4).and_then(hex_nibble),
            at(5).and_then(hex_nibble),
        )
    {
        // The lower byte only (:75), plus 0x20 for full width ASCII (:79-82).
        let low = (h4 << 4).saturating_add(h5);
        let decoded = if low > 0x00 && low < 0x5f && h2 == 15 && h3 == 15 {
            low.saturating_add(0x20)
        } else {
            low
        };
        rewrite.replace(i, end(SIX), &[decoded]);
        return SIX;
    }

    // `\xHH` (:86-91): `i+3 < inputLen` is "the byte at i+3 exists".
    if at(1) == Some(b'x')
        && let (Some(h2), Some(h3)) = (at(2).and_then(hex_nibble), at(3).and_then(hex_nibble))
    {
        rewrite.replace(i, end(FOUR), &[(h2 << 4).saturating_add(h3)]);
        return FOUR;
    }

    // `\OOO`, one byte, `\000` to `\377` (:92-124): up to three octal digits, two when a third would not fit.
    if at(1).is_some_and(is_octal) {
        let mut digits = [0_u8; 3];
        let mut count = 0_usize;
        for (slot, offset) in digits.iter_mut().zip(1..) {
            match at(offset) {
                Some(digit) if is_octal(digit) => {
                    *slot = digit;
                    count = count.saturating_add(1);
                }
                _ => break,
            }
        }
        // "Do not use 3 characters if we will be > 1 byte" (:110-114).
        if count == 3 && digits.first().is_some_and(|&first| first > b'3') {
            count = 2;
        }
        let value = octal_low_byte(digits.get(..count).unwrap_or_default());
        let len = ONE.saturating_add(count);
        rewrite.replace(i, end(len), &[value]);
        return len;
    }

    // `\C` (:125-151): the seven named controls, and for the rest (`\?`, `\\`, `\'`, `\"`, ...) just the removal of
    // the backslash.
    if let Some(next) = at(1) {
        let decoded = match next {
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        };
        rewrite.replace(i, end(TWO), &[decoded]);
        return TWO;
    }

    // Not enough bytes (:152-158): the backslash stays, and the one byte is all there is.
    ONE
}

/// `jsExtendedUnicodeEscapeLen` (`js_decode.go:175-197`): the number of hex digits of the `\u{H...H}` whose first
/// digit is at `pos`, or 0 when it has no digit, more than six after its leading zeros, or no closing `}`.
fn extended_unicode_escape_len(input: &[u8], pos: usize) -> usize {
    let digits = input
        .get(pos..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| hex_nibble(byte).is_some())
        .count();
    let closed = input.get(pos.saturating_add(digits)) == Some(&b'}');
    let leading_zeros = input
        .get(pos..pos.saturating_add(digits))
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| byte == b'0')
        .count();
    if digits == 0 || !closed || digits.saturating_sub(leading_zeros) > 6 {
        0
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = js_decode(input);
        (out.value.into_owned(), out.changed)
    }

    /// `testdata/jsDecode.json` and `js_decode_test.go:8-94` (`TestCJSDecode`), whose `changed` is `input != want`.
    #[test]
    fn coraza_cases() {
        for (input, want) in [
            (&b""[..], &b""[..]),
            (b"hello world", b"hello world"),
            (b"Test\0Case", b"Test\0Case"),
            (b"\\\\0", b"\\0"),
            (b"\\", b"\\"),
            (b"\\x41", b"A"),
            (b"\\xff", b"\xff"),
            (b"\\x00", b"\0"),
            (b"\\u", b"u"),
            (b"\\u\\u0", b"uu0"),
            (b"\\u\\u0\\u01", b"uu0u01"),
            (b"\\u\\u0\\u01\\u012", b"uu0u01u012"),
            (b"\\u0041", b"A"),
            (b"\\uabcd", b"\xcd"),
            (b"\\uff21", b"A"),
            (b"\\uff01", b"!"),
            (b"\\uff5e", b"~"),
            (b"\\a", b"a"),
            (b"\\a\\b\\f\\n\\r\\t\\v", b"a\x08\x0c\n\r\t\x0b"),
            (b"\\?", b"?"),
            (b"\\'", b"'"),
            (b"\\\"", b"\""),
            (b"\\u{61}\\u{6c}\\u{65}\\u{72}\\u{74}", b"alert"),
            (b"\\u{ff01}", b"!"),
            (b"\\u{1}", b"\x01"),
            (b"\\u{41}", b"A"),
            (b"\\u{", b"u{"),
            (b"\\u{41", b"u{41"),
            (b"\\u{zz}", b"u{zz}"),
            (b"\\u{0ff01}", b"!"),
            (b"\\u{00ff01}", b"!"),
            (b"\\u{0ff5e}", b"~"),
            (b"\\u{000061}", b"a"),
            (b"\\u{0000061}", b"a"),
            (b"\\u{00000000ff01}", b"!"),
            (b"\\u{01234567}", b"u{01234567}"),
            (b"\\u{1234567}", b"u{1234567}"),
            (b"\\u{0FF5e}", b"~"),
            (b"\\u{}", b"u{}"),
            (b"\\u{0}", b"\0"),
            (b"\\u{41}\\u0042", b"AB"),
            // `js_decode_test.go:99-139` (`TestJSDecodeOctal`).
            (b"\\101", b"A"),
            (b"\\0", b"\0"),
            (b"\\1", b"\x01"),
            (b"\\16", b"\x0e"),
            (b"\\163\\143\\162\\151\\160\\164", b"script"),
            (b"\\377", b"\xff"),
            (b"\\200", b"\x80"),
            (b"\\400", b" 0"),
            (b"\\477", b"'7"),
            (b"\\168", b"\x0e8"),
            (b"<\\163\\143\\162\\151\\160\\164>", b"<script>"),
            // `testdata/jsDecode.json`.
            (b"8966\\x0a\\x00\\x00", b"8966\n\0\0"),
            (b"\\\\a\\\\b", b"\\a\\b"),
        ] {
            assert_eq!(run(input), (want.to_vec(), input != want), "{input:?}");
        }
    }

    #[test]
    fn the_whole_testdata_line_decodes() {
        // `testdata/jsDecode.json:4`: `\\a\\b\\f\\n\\r\\t\\v\?\'\"\0\12\123\x00\xff`, the `\x` of its output unquoted.
        assert_eq!(
            run(b"\\\\a\\\\b\\\\f\\\\n\\\\r\\\\t\\\\v\\?\\'\\\"\\0\\12\\123\\x00\\xff"),
            (b"\\a\\b\\f\\n\\r\\t\\v?'\"\0\x0aS\0\xff".to_vec(), true)
        );
    }

    #[test]
    fn a_trailing_backslash_stays_and_leaves_the_flag_unset() {
        let out = js_decode(b"abc\\");
        assert_eq!(out.value.as_ref(), b"abc\\");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
        // The backslash of a decoded escape does not make the tail "decoded".
        assert_eq!(run(b"\\n\\"), (b"\n\\".to_vec(), true));
    }

    #[test]
    fn the_unicode_escape_keeps_the_low_byte_and_folds_full_width() {
        // `\uff00` and `\uff5f` are outside U+FF01-U+FF5E (:79).
        assert_eq!(run(b"\\uff00\\uff5f"), (b"\0_".to_vec(), true));
        // A surrogate pair is two escapes, each cut to its low byte.
        assert_eq!(run(b"\\ud83d\\ude00"), (b"=\0".to_vec(), true));
        // Only one `f` makes it no fold: `\ufe21` keeps 0x21.
        assert_eq!(run(b"\\ufe21"), (b"!".to_vec(), true));
    }

    #[test]
    fn a_short_or_invalid_escape_falls_through_to_the_generic_case() {
        for (input, want) in [
            (&b"\\u004"[..], &b"u004"[..]),
            (b"\\u00zz", b"u00zz"),
            (b"\\x4", b"x4"),
            (b"\\xzz", b"xzz"),
            (b"\\X41", b"X41"),
            (b"\\8", b"8"),
        ] {
            assert_eq!(run(input), (want.to_vec(), true), "{input:?}");
        }
    }
}
