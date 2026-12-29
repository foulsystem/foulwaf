// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@validateUrlEncoding` and `@validateUtf8Encoding`: checks of a value's encoding, with no operand.
//!
//! Both follow Coraza (behaviour only, D24): `coraza v3.9.0:internal/operators/validate_url_encoding.go:47-77` and
//! `coraza v3.9.0:internal/operators/validate_utf8_encoding.go:41-43`. Each operator *matches* when the value breaks
//! the rule, and neither captures.

/// Whether `value` holds a `%` not followed by two hex digits (`validate_url_encoding.go:60-77`).
///
/// A `%` with fewer than two bytes after it is invalid (`:68-70`), as is one whose next two bytes are not both
/// ASCII hex digits (`:71-73`, `isHexDigit` `:56-58`); a valid escape is skipped whole (`:74`), so `%%41` is invalid
/// at its first `%`.
/// An empty value is valid (`:48-50`), as is one with no `%`.
pub(crate) fn invalid_url_encoding(value: &[u8]) -> bool {
    let mut rest = value;
    while let Some(at) = rest.iter().position(|&b| b == b'%') {
        match rest.get(at..) {
            Some([_, high, low, tail @ ..])
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                rest = tail;
            }
            _ => return true,
        }
    }
    false
}

/// Whether `value` is not valid UTF-8, as Go's `utf8.ValidString` decides (`validate_utf8_encoding.go:42`).
///
/// Go and Rust reject the same sequences: a stray continuation byte, a truncated sequence, an overlong form
/// (`c0 af`), a surrogate (`ed a0 80`) and a code point above U+10FFFF.
pub(crate) fn invalid_utf8(value: &[u8]) -> bool {
    std::str::from_utf8(value).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `coraza v3.9.0:internal/operators/validate_url_encoding_test.go:17-32`.
    #[test]
    fn coraza_url_encoding_unit_vectors() {
        for (input, invalid) in [
            ("", false),
            ("hello world", false),
            ("%2F", false),
            ("%2f", false),
            ("%2F%3a", false),
            ("/index.html?foo=%20bar", false),
            ("%00", false),
            ("%26", false),
            ("%41%42%43", false),
            ("100%25 done", false),
            ("%GF", true),
            ("%2G", true),
            ("%2", true),
            ("%", true),
            ("%2F%2", true),
            ("100%", true),
        ] {
            assert_eq!(invalid_url_encoding(input.as_bytes()), invalid, "{input:?}");
        }
    }

    /// `coraza v3.9.0:internal/operators/testdata/validateUrlEncoding.json`.
    #[test]
    fn coraza_url_encoding_testdata() {
        for (input, invalid) in [
            ("", false),
            ("Hello%20World!", false),
            ("Hello+World!", false),
            ("HelloWorld!", false),
            ("%00Hello%20World!", false),
            ("Hello%20World!%00", false),
            ("%00", false),
            ("%ff", false),
            ("%0", true),
            ("%f", true),
            ("%", true),
            ("%0z", true),
            ("%z0", true),
            ("%0%", true),
            ("x=new %w20$", true),
        ] {
            assert_eq!(invalid_url_encoding(input.as_bytes()), invalid, "{input:?}");
        }
    }

    /// A valid escape is consumed whole: the `%` it decodes to is not rescanned, the one after it is.
    #[test]
    fn a_valid_escape_is_skipped_whole() {
        assert!(!invalid_url_encoding(b"%25%25"));
        assert!(!invalid_url_encoding(b"a%41b%42c"));
        assert!(invalid_url_encoding(b"%%41"));
        assert!(invalid_url_encoding(b"%41%"));
        assert!(invalid_url_encoding(b"%41%4"));
        assert!(invalid_url_encoding(b"ok%41then%zz"));
    }

    /// Every byte pair after a `%`: valid exactly when both are ASCII hex digits.
    #[test]
    fn only_two_hex_digits_make_an_escape() {
        for high in 0..=255_u8 {
            for low in 0..=255_u8 {
                let valid = high.is_ascii_hexdigit() && low.is_ascii_hexdigit();
                assert_eq!(
                    invalid_url_encoding(&[b'%', high, low]),
                    !valid,
                    "{high:#x} {low:#x}"
                );
            }
        }
    }

    /// `coraza v3.9.0:internal/operators/testdata/validateUtf8Encoding.json`: the valid rows are sampled (27 rows of
    /// text in many scripts, all valid UTF-8); every invalid row is here. The test harness turns `\u0000` and `\x..`
    /// escapes into raw bytes (`coraza v3.9.0:internal/operators/operators_test.go:131-143`).
    #[test]
    fn coraza_utf8_testdata() {
        assert!(!invalid_utf8(b""));
        assert!(!invalid_utf8(
            "Je peux manger du verre, Ã§a ne me fait pas de mal.".as_bytes()
        ));
        assert!(!invalid_utf8(
            "Puedo comer vidrio, no me hace daÃ±o.".as_bytes()
        ));
        for input in [&b"\0\xe4"[..], b"\xe4", b"\x03\xbf", b"\xc9\x3b", b"\xff\0"] {
            assert!(invalid_utf8(input), "{input:?}");
        }
    }

    /// The sequences Go's `utf8.ValidString` rejects beyond the testdata, from the live side-by-side run against
    /// Coraza (920250 on `/%ff/` and `/%c0%af/`).
    #[test]
    fn overlong_surrogate_and_out_of_range_forms_are_invalid() {
        for input in [
            &b"\xff"[..],
            b"\xc0\xaf",
            b"\xe0\x80\xaf",
            b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80",
            b"a\x80b",
            b"\xf0\x9f\x98",
        ] {
            assert!(invalid_utf8(input), "{input:?}");
        }
        assert!(!invalid_utf8("\u{10ffff}\u{d7ff}\u{e000}é😀".as_bytes()));
    }
}
