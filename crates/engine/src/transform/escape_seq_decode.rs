// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `escapeSeqDecode`: ANSI C escape sequences.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/escape_seq_decode.go:13-119`; see `NOTICE`
//! (D24).
//!
//! Go decodes in place; here the decoded bytes are the edits of a [`Rewriter`], so the bytes between escapes are
//! copied once, and not at all when the input holds no backslash.

use super::go::Rewriter;
use super::octal::{is_octal, octal_low_byte};
use super::{Transformed, hex_nibble};

/// Coraza's `escapeSeqDecode` (`escape_seq_decode.go:13-21`): the flag is set when a backslash that has a byte after
/// it was handled (`:68`, `:78`, `:97`, `:106`); a backslash that ends the input stays and leaves it unset.
pub(super) fn escape_seq_decode(input: &[u8]) -> Transformed<'_> {
    let Some(pos) = input.iter().position(|&byte| byte == b'\\') else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut i = pos;
    while let Some(&byte) = input.get(i) {
        i = match input.get(i.saturating_add(1)) {
            // `(input[i] == '\\') && (i+1 < inputLen)` (:31).
            Some(&next) if byte == b'\\' => escape(input, i, next, &mut rewrite),
            _ => i.saturating_add(1),
        };
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

/// The backslash at `i`, followed by `next` (`escape_seq_decode.go:32-106`): decodes the escape into `rewrite`.
/// Returns where to go on.
fn escape(input: &[u8], i: usize, next: u8, rewrite: &mut Rewriter<'_>) -> usize {
    let at = |offset: usize| input.get(i.saturating_add(offset)).copied();
    let after = |len: usize| i.saturating_add(len);

    // The named escapes (:37-62).
    let named = match next {
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b'f' => Some(0x0c),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        b'v' => Some(0x0b),
        b'\\' | b'?' | b'\'' | b'"' => Some(next),
        _ => None,
    };
    if let Some(decoded) = named {
        rewrite.replace(i, after(2), &[decoded]);
        return after(2);
    }

    // `\xHH` (:73-80): `i+3 < inputLen` is "the byte at i+3 exists".
    if matches!(next, b'x' | b'X')
        && let (Some(h2), Some(h3)) = (at(2).and_then(hex_nibble), at(3).and_then(hex_nibble))
    {
        rewrite.replace(i, after(4), &[h2 << 4 | h3]);
        return after(4);
    }

    // `\O`, `\OO` and `\OOO` (:82-100): up to three octal digits, whose value is cut to its low byte, as ModSecurity's
    // `strtol(...) & 0xFF` does, so `\777` is `0xff`.
    if is_octal(next) {
        let mut digits = [next, 0, 0];
        let mut count = 1_usize;
        for (slot, offset) in digits.iter_mut().zip(1..).skip(1) {
            match at(offset) {
                Some(digit) if is_octal(digit) => {
                    *slot = digit;
                    count = count.saturating_add(1);
                }
                _ => break,
            }
        }
        let value = octal_low_byte(digits.get(..count).unwrap_or_default());
        rewrite.replace(i, after(count.saturating_add(1)), &[value]);
        return after(count.saturating_add(1));
    }

    // "Didn't recognise encoding, copy raw bytes" (:102-106): the backslash goes, the byte stays.
    rewrite.replace(i, after(2), &[next]);
    after(2)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = escape_seq_decode(input);
        (out.value.into_owned(), out.changed)
    }

    /// `testdata/escapeSeqDecode.json`, its `\u0000` read as a NUL as the harness of `transformations_test.go:44-46`
    /// does.
    #[test]
    fn coraza_cases() {
        for (input, want, changed) in [
            (&b""[..], &b""[..], false),
            (b"TestCase", b"TestCase", false),
            (b"Test\0Case", b"Test\0Case", false),
            (
                b"\\a\\b\\f\\n\\r\\t\\v\\?\\'\\\"\\0\\12\\123\\x00\\xff",
                b"\x07\x08\x0c\n\r\t\x0b?'\"\0\nS\0\xff",
                true,
            ),
            (b"\\8\\9\\666\\xag\\xga\\0123", b"89\xb6xagxga\n3", true),
            (b"\\0", b"\0", true),
            (b"\\01", b"\x01", true),
            (b"\\012", b"\n", true),
            (b"\\", b"\\", false),
            (b"\\\0", b"\0", true),
            (b"<\\563\\543\\562\\551\\560\\564>", b"<script>", true),
            (b"\\377", b"\xff", true),
            (b"\\666", b"\xb6", true),
            (b"\\777", b"\xff", true),
            (b"\\412", b"\n", true),
        ] {
            assert_eq!(run(input), (want.to_vec(), changed), "{input:?}");
        }
    }

    #[test]
    fn a_trailing_backslash_stays_and_leaves_the_flag_unset() {
        let out = escape_seq_decode(b"abc\\");
        assert_eq!(out.value.as_ref(), b"abc\\");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert_eq!(run(b"\\n\\"), (b"\n\\".to_vec(), true));
    }

    #[test]
    fn a_hex_escape_needs_two_digits_and_either_case_of_x() {
        assert_eq!(run(b"\\x41\\X42"), (b"AB".to_vec(), true));
        // `\x4` is too short: the backslash goes, `x4` stays (:102-106).
        assert_eq!(run(b"\\x4"), (b"x4".to_vec(), true));
        assert_eq!(run(b"\\x4g"), (b"x4g".to_vec(), true));
    }

    #[test]
    fn at_most_three_octal_digits_are_read() {
        assert_eq!(run(b"\\1234"), (b"S4".to_vec(), true));
        assert_eq!(run(b"\\18"), (b"\x018".to_vec(), true));
    }
}
