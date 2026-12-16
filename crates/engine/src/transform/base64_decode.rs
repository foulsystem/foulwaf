//! `base64Decode`: the strict, partial-tolerant decoder.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/base64decode.go:11-124`, the `ext == false`
//! half of `doBase64decode`; see `NOTICE` (D24). `base64DecodeExt` is not ported: CRS does not use it (D2).
//!
//! Go's decoder is its own, not `encoding/base64`, because Coraza wants what was decoded before the first invalid
//! byte (`base64decode.go:27-33`); so does this one, and `encoding/base64` is not involved.

use std::borrow::Cow;

use super::Transformed;

/// Coraza's `base64decode` (`base64decode.go:34-37`): the flag is always set, even for the empty input, which comes
/// back as it is (`:41-43`).
///
/// Decoding stops at the first `=`, space or byte outside the alphabet; `\r` and `\n` are skipped; padding is
/// optional; a last group of one character gives nothing (`:112-121`). `-` and `_` of the URL-safe alphabet are not in
/// the alphabet here, only for the `Ext` variant (`:72-79`).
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
    for &byte in input {
        // New line characters are ignored (:59-61).
        if byte == b'\r' || byte == b'\n' {
            continue;
        }
        // Padding always ends decoding (:63-65). A space does too.
        if byte == b'=' || byte == b' ' {
            break;
        }
        // An invalid character, including any byte above 127, ends it too, keeping what was decoded (:81-99).
        let Some(sextet) = sextet(byte) else {
            break;
        };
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
    // The remaining characters (:112-121): two make one byte, three make two.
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

/// The value of a character of the standard alphabet (`base64DecMap`, `base64decode.go:11-25`, where 127 is invalid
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

    /// `testdata/base64Decode.json`. Its `ret` is 0 for the empty input, but Coraza's harness reads it only for the
    /// path transformations, and `base64decode.go:36` returns true.
    #[test]
    fn coraza_cases() {
        for (input, want) in [
            (&b""[..], &b""[..]),
            (b"VGVzdENhc2U=", b"TestCase"),
            (b"VGVzdENhc2Ux", b"TestCase1"),
            (b"VGVzdENhc2UxMg==", b"TestCase12"),
            (b"VGVzdABDYXNl", b"Test\0Case"),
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
    fn decoding_stops_at_padding_a_space_or_an_invalid_byte_and_keeps_what_came_before() {
        assert_eq!(run(b"QUJD=QUJD"), (b"ABC".to_vec(), true));
        assert_eq!(run(b"QUJD QUJD"), (b"ABC".to_vec(), true));
        assert_eq!(run(b"QUJD!QUJD"), (b"ABC".to_vec(), true));
        assert_eq!(run(b"QUJD\xffQUJD"), (b"ABC".to_vec(), true));
        // The URL-safe alphabet is invalid here.
        assert_eq!(run(b"QU-_"), (b"A".to_vec(), true));
        // A partial group is flushed at the stop: `QUJDQ=` is `ABC` and one character, which gives nothing.
        assert_eq!(run(b"QUJDQQ=="), (b"ABCA".to_vec(), true));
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
