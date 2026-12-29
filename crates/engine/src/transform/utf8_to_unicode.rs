// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `utf8toUnicode`: every non-ASCII character, and every overlong form, as `%uHHHH`.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/utf8_to_unicode.go:24-113`; see `NOTICE` (D24).
//!
//! An invalid byte is kept as it is (GHSA-hc79), except where an overlong two-, three- or four-byte form starts: that
//! form is escaped as the value it encodes, even an ASCII one (GHSA-f4rm), so `C0 AF` gives `%u002f`.

use super::Transformed;
use super::go::{Rewriter, Runes};

/// Lowercase hex digits, as `strconv.AppendUint(res, c, 16)` writes them (`utf8_to_unicode.go:69`).
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Coraza's `utf8ToUnicode` (`utf8_to_unicode.go:24-75`): the flag is set when a character was escaped.
pub(super) fn utf8_to_unicode(input: &[u8]) -> Transformed<'_> {
    if input.is_ascii() {
        return Transformed::unchanged(input);
    }
    let mut rewrite = Rewriter::new(input);
    let mut escape = Vec::new();
    // The end of the last overlong form: the continuation bytes before it are part of it (:71).
    let mut resume = 0;
    for rune in Runes::new(input) {
        if rune.at < resume {
            continue;
        }
        let (code, end) = if rune.valid {
            (u32::from(rune.ch), rune.end())
        } else if let Some((code, width)) = input.get(rune.at..).and_then(decode_overlong) {
            (code, rune.at.saturating_add(width))
        } else {
            // Not valid UTF-8: the byte stays (:58-60).
            continue;
        };
        resume = end;
        if rune.valid && code < 0x80 {
            continue;
        }
        // `%u`, zero padded to four digits (:64-68), then the digits; `numHexDigits` (:103-113) caps the padding at
        // 4, so a value above `0xffff` has five or six digits.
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
        rewrite.replace(rune.at, end, &escape);
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

/// `decodeOverlong` (`utf8_to_unicode.go:80-101`): the value and the width of an overlong form at the start of
/// `bytes`, one that encodes a value a shorter form could hold. Go's bounds on the second byte of a three- or four-byte
/// form (`:95`, `:97`) always hold here: past them, with its continuation bytes, the form is valid, and only an invalid
/// one gets here (`:47`).
fn decode_overlong(bytes: &[u8]) -> Option<(u32, usize)> {
    let continued = |width: usize| {
        bytes
            .get(1..width)
            .is_some_and(|rest| rest.iter().all(|&byte| byte & 0xc0 == 0x80))
    };
    let low = |at: usize| bytes.get(at).map_or(0, |&byte| u32::from(byte & 0x3f));
    // The bit fields never overlap, so adding joins them as `|` would, and leaves mutation testing no `^` twin to miss
    // (D72).
    match *bytes {
        [lead @ (0xc0 | 0xc1), ..] if continued(2) => {
            Some(((u32::from(lead & 0x1f) << 6).saturating_add(low(1)), 2))
        }
        [0xe0, ..] if continued(3) => Some(((low(1) << 6).saturating_add(low(2)), 3)),
        [0xf0, ..] if continued(4) => Some((
            (low(1) << 12)
                .saturating_add(low(2) << 6)
                .saturating_add(low(3)),
            4,
        )),
        _ => None,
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
    fn an_invalid_byte_stays_and_leaves_the_flag_unset() {
        // A surrogate, above U+10FFFF, a truncated sequence, a stray continuation byte.
        for input in [
            &b"\xed\xa0\x80"[..],
            b"\xf4\x90\x80\x80",
            b"a\xe2\x82",
            b"\x80",
            b"\xc0",
        ] {
            assert_eq!(run(input), (input.to_vec(), false), "{input:?}");
        }
        assert_eq!(run(b"\xff\xc3\xa9"), (b"\xff%u00e9".to_vec(), true));
        assert_eq!(run("\u{fffd}".as_bytes()), (b"%ufffd".to_vec(), true));
    }

    #[test]
    fn an_overlong_form_is_escaped_as_the_value_it_encodes() {
        assert_eq!(run(b"\xc0\x80"), (b"%u0000".to_vec(), true));
        assert_eq!(run(b"..\xc0\xaf"), (b"..%u002f".to_vec(), true));
        assert_eq!(run(b"\xc1\xbf"), (b"%u007f".to_vec(), true));
        assert_eq!(run(b"\xe0\x80\xaf"), (b"%u002f".to_vec(), true));
        assert_eq!(run(b"\xe0\x9f\xbf"), (b"%u07ff".to_vec(), true));
        assert_eq!(run(b"\xf0\x80\x80\xaf"), (b"%u002f".to_vec(), true));
        assert_eq!(run(b"\xf0\x8f\xbf\xbd"), (b"%ufffd".to_vec(), true));
        // The continuation bytes are part of the form; one too few, or a shortest form, is no overlong.
        assert_eq!(run(b"\xc0\xaf\xaf"), (b"%u002f\xaf".to_vec(), true));
        assert_eq!(run(b"\xe0\x80"), (b"\xe0\x80".to_vec(), false));
        assert_eq!(run(b"\xe0\xa0"), (b"\xe0\xa0".to_vec(), false));
        assert_eq!(run(b"\xf0\x90\x80"), (b"\xf0\x90\x80".to_vec(), false));
        assert_eq!(run(b"\xc0a"), (b"\xc0a".to_vec(), false));
    }

    #[test]
    fn ascii_is_borrowed_and_leaves_the_flag_unset() {
        let out = utf8_to_unicode(b"plain %u0041 text");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
    }
}
