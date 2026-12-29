// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Go's string functions that more than one body processor needs: `strings.TrimSpace` and `strconv.Quote` (`%q`).

use std::fmt::Write as _;
use std::num::NonZeroUsize;

use crate::step::{ONE, THREE, TWO};

/// The length of the space `strings.TrimSpace` trims at the start of `bytes`, if there is one: Go's `unicode.IsSpace`
/// as UTF-8, which is more than ASCII's: U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F
/// and U+3000 too.
const fn space_len(bytes: &[u8]) -> Option<NonZeroUsize> {
    match bytes {
        [b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r', ..] => Some(ONE),
        [0xc2, 0x85 | 0xa0, ..] => Some(TWO),
        [0xe1, 0x9a, 0x80, ..]
        | [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..]
        | [0xe2, 0x81, 0x9f, ..]
        | [0xe3, 0x80, 0x80, ..] => Some(THREE),
        _ => None,
    }
}

/// The length of the space `strings.TrimSpace` trims at the end of `bytes`, if there is one: the encodings of
/// [`space_len`] read from the end.
const fn space_len_end(bytes: &[u8]) -> Option<NonZeroUsize> {
    match bytes {
        [.., b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'] => Some(ONE),
        [.., 0xc2, 0x85 | 0xa0] => Some(TWO),
        [.., 0xe1, 0x9a, 0x80]
        | [.., 0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf]
        | [.., 0xe2, 0x81, 0x9f]
        | [.., 0xe3, 0x80, 0x80] => Some(THREE),
        _ => None,
    }
}

/// `strings.TrimLeftFunc(bytes, unicode.IsSpace)`.
pub(super) fn trim_unicode_start(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = space_len(bytes).and_then(|len| bytes.get(len.get()..)) {
        bytes = rest;
    }
    bytes
}

/// Go's `strings.TrimSpace` and `bytes.TrimSpace` (`go1.26.1 src/bytes/bytes.go:1104-1133`): Unicode white space
/// trimmed at both ends. An invalid byte is not space, and neither is a cut multi-byte space.
#[must_use]
pub fn trim_unicode(bytes: &[u8]) -> &[u8] {
    let mut bytes = trim_unicode_start(bytes);
    while let Some(rest) = space_len_end(bytes)
        .and_then(|len| bytes.len().checked_sub(len.get()))
        .and_then(|end| bytes.get(..end))
    {
        bytes = rest;
    }
    bytes
}

/// `strconv.Quote` (`%q`) of bytes: an invalid byte is `\xNN`, a character that is not printable is escaped.
///
/// It approximates `IsPrint`: a character is printable here if it is no control character and no white space but
/// the space itself. Go also escapes unassigned code points and format characters, which this does not (D65).
pub(super) fn quote(text: &[u8]) -> Vec<u8> {
    let mut out = String::from("\"");
    let mut rest = text;
    while !rest.is_empty() {
        let (valid, bad) = match std::str::from_utf8(rest) {
            Ok(valid) => (valid, 0),
            Err(error) => (
                std::str::from_utf8(rest.get(..error.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
                // A sequence cut by the end (`None`) is invalid up to the end: Go prints each of its bytes.
                error
                    .error_len()
                    .unwrap_or_else(|| rest.len().saturating_sub(error.valid_up_to())),
            ),
        };
        for character in valid.chars() {
            escape(&mut out, character);
        }
        let skipped = valid.len().saturating_add(bad);
        for &byte in rest.get(valid.len()..skipped).unwrap_or_default() {
            let _ = write!(out, "\\x{byte:02x}");
        }
        rest = rest.get(skipped..).unwrap_or_default();
    }
    out.push('"');
    out.into_bytes()
}

/// `appendEscapedRune` of `strconv` for the quote `"`.
fn escape(out: &mut String, character: char) {
    match character {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        ' ' => out.push(' '),
        other if other.is_control() || other.is_whitespace() => {
            let code = u32::from(other);
            // Writing to a string cannot fail.
            let _ = if code < 0x80 {
                write!(out, "\\x{code:02x}")
            } else if code < 0x1_0000 {
                write!(out, "\\u{code:04x}")
            } else {
                write!(out, "\\U{code:08x}")
            };
        }
        other => out.push(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `space_len` and `space_len_end` match `char::is_whitespace`, whose set is Go's `unicode.IsSpace` (the Unicode
    /// `White_Space` property): every code point, alone and between two letters.
    #[test]
    fn trim_unicode_agrees_with_unicode_white_space_for_every_char() {
        for c in char::MIN..=char::MAX {
            let alone = c.to_string();
            assert_eq!(
                trim_unicode(alone.as_bytes()).is_empty(),
                c.is_whitespace(),
                "U+{:04X}",
                u32::from(c)
            );
            let between = format!("a{c}b");
            assert_eq!(trim_unicode(between.as_bytes()), between.as_bytes());
        }
    }

    #[test]
    fn quote_is_strconv_quote() {
        assert_eq!(quote(b"a\"b\\c\n\xff"), b"\"a\\\"b\\\\c\\n\\xff\"");
        assert_eq!(quote("é".as_bytes()), "\"é\"".as_bytes());
        assert_eq!(quote(b"\x01"), b"\"\\x01\"");
        // A sequence the end cuts is quoted byte for byte.
        assert_eq!(quote(b"a\xe2\x82"), b"\"a\\xe2\\x82\"");
        assert_eq!(quote(b"\xffb"), b"\"\\xffb\"");
    }

    /// An invalid byte is not space, and a cut multi-byte space is not either.
    #[test]
    fn trim_unicode_leaves_invalid_utf8_alone() {
        assert_eq!(trim_unicode(b"\xc2 a \xc2"), b"\xc2 a \xc2");
        assert_eq!(trim_unicode(b"\xe2\x80"), b"\xe2\x80");
    }
}
