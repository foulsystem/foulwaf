// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `base64Decode`: decodes the whole value over the standard alphabet, skipping every other byte.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/base64decode.go:10-115`, the `url == false` half of
//! `doBase64decode`; see `NOTICE` (D24). `base64DecodeExt` is not ported: CRS does not use it (D2).
//!
//! Go's decoder is its own, not `encoding/base64`, which rejects a byte outside the alphabet instead of skipping it;
//! so is this one.

use std::borrow::Cow;

use super::Transformed;

/// Coraza's `base64decode` (`base64decode.go:35-38`): the flag is always set, even for the empty input, which comes
/// back as it is (`:46-48`).
///
/// Every byte outside the standard alphabet, `=`, whitespace, NUL, `-` and `_` included, is skipped and decoding goes
/// on as one stream; padding is optional; a last group of one character gives nothing (`:54-112`).
pub(super) fn base64_decode(input: &[u8]) -> Transformed<'_> {
    if input.is_empty() {
        return Transformed {
            value: Cow::Borrowed(input),
            changed: true,
        };
    }
    let mut value = Vec::with_capacity(input.len());
    // The bits of the group so far, and how many characters make them (Go's `x` and `n`).
    let mut group = 0_u32;
    let mut count = 0_u8;
    // A byte outside the alphabet, `=` included, is skipped (:57-63, :79-90).
    for sextet in input.iter().filter_map(|&byte| sextet(byte)) {
        group = group << 6 | u32::from(sextet);
        count = count.saturating_add(1);
        if count == 4 {
            value.extend_from_slice(&[
                low_byte(group >> 16),
                low_byte(group >> 8),
                low_byte(group),
            ]);
            count = 0;
            group = 0;
        }
    }
    // The remaining characters (:103-112): two make one byte, three make two.
    match count {
        2 => value.push(low_byte(group << 12 >> 16)),
        3 => {
            let group = group << 6;
            value.extend_from_slice(&[low_byte(group >> 16), low_byte(group >> 8)]);
        }
        _ => {}
    }
    Transformed {
        value: Cow::Owned(value),
        changed: true,
    }
}

/// The value of a character of the standard alphabet (`base64DecMap`, `base64decode.go:10-24`, where 127 is invalid
/// and `=` is 64 but never reaches the lookup).
const fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.saturating_sub(b'A')),
        b'a'..=b'z' => Some(byte.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(byte.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Go's `byte(x)`: the low eight bits.
fn low_byte(value: u32) -> u8 {
    u8::try_from(value & 0xff).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = base64_decode(input);
        (out.value.into_owned(), out.changed)
    }

    /// `testdata/base64Decode.json` and `base64decode_test.go:13-175` (`b64DecodeTests`). The JSON's `ret` is 0 for
    /// the empty input, but Coraza's harness reads it only for the path transformations, and `base64decode.go:37`
    /// returns true.
    #[test]
    fn coraza_cases() {
        for (input, want) in [
            (&b""[..], &b""[..]),
            (b"VGVzdENhc2U=", b"TestCase"),
            (b"VGVzdENhc2Ux", b"TestCase1"),
            (b"VGVzdENhc2UxMg==", b"TestCase12"),
            (b"VGVzdABDYXNl", b"Test\0Case"),
            (b"PFR FU1Q+", b"<TEST>"),
            (
                b"P.HNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
                b"<script>alert(1)</script>",
            ),
            (
                b"PHNjcmlwd.D5hbGVydCgxKTwvc2NyaXB0Pg==",
                b"<script>alert(1)</script>",
            ),
            (
                b"PHNjcmlwdD.5hbGVydCgxKTwvc2NyaXB0Pg==",
                b"<script>alert(1)</script>",
            ),
            (b"PFRFU1Q-", b"<TEST"),
            (b"=PHNjcmlwdD4", b"<script>"),
            (b"dzBz\xc2\xa9V==", b"w0s"),
            (b"\xc2\xa9dzBzV==", b"w0s"),
            (b"FPucA9l+", b"\x14\xfb\x9c\x03\xd9\x7e"),
        ] {
            assert_eq!(run(input), (want.to_vec(), true), "{input:?}");
        }
    }

    #[test]
    fn padding_is_optional() {
        assert_eq!(run(b"VGVzdENhc2UxMg"), (b"TestCase12".to_vec(), true));
        assert_eq!(run(b"QQ"), (b"A".to_vec(), true));
        assert_eq!(run(b"QUI"), (b"AB".to_vec(), true));
        // One character is not enough for a byte.
        assert_eq!(run(b"Q"), (b"".to_vec(), true));
        assert_eq!(run(b"QUJDQ"), (b"ABC".to_vec(), true));
    }

    #[test]
    fn padding_a_space_or_an_invalid_byte_is_skipped_and_decoding_goes_on() {
        assert_eq!(run(b"QUJD=QUJD"), (b"ABCABC".to_vec(), true));
        assert_eq!(run(b"QUJD QUJD"), (b"ABCABC".to_vec(), true));
        assert_eq!(run(b"QUJD!QUJD"), (b"ABCABC".to_vec(), true));
        assert_eq!(run(b"QUJD\xffQUJD"), (b"ABCABC".to_vec(), true));
        // Inside a group too: the stream is one.
        assert_eq!(run(b"QU=J\0D"), (b"ABC".to_vec(), true));
        // The URL-safe alphabet is outside the standard one.
        assert_eq!(run(b"QU-_JD"), (b"ABC".to_vec(), true));
        // Padding between groups does not flush the partial one: `QQ` then `QQ` is one group.
        assert_eq!(run(b"QQ==QQ=="), (b"A\x04\x10".to_vec(), true));
        assert_eq!(run(b"=\0 "), (b"".to_vec(), true));
    }

    #[test]
    fn new_lines_are_skipped_anywhere() {
        assert_eq!(run(b"QU\r\nJD\nQQ=="), (b"ABCA".to_vec(), true));
        assert_eq!(run(b"\r\n"), (b"".to_vec(), true));
    }

    #[test]
    fn every_character_of_the_alphabet_has_its_value() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (value, &character) in alphabet.iter().enumerate() {
            assert_eq!(sextet(character), u8::try_from(value).ok(), "{character}");
        }
        assert_eq!((0..=u8::MAX).filter_map(sextet).count(), 64);
    }
}
