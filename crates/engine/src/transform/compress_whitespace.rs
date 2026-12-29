// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `compressWhitespace`: each run of whitespace becomes one space.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/compress_whitespace.go:12-82`; see `NOTICE`
//! (D24).
//!
//! The whitespace is Latin-1's: `\t \n \v \f \r`, space, `U+0085` and `U+00A0`, and also a raw `0xA0` byte that
//! starts no valid UTF-8 sequence (`:55-68`). Other bytes, invalid ones included, are copied as they are.

use super::Transformed;
use super::go::{Rewriter, Rune, Runes};

/// A bare `0xA0` byte (`compress_whitespace.go:68`); `removeWhitespace` drops it too.
pub(super) const RAW_NBSP: u8 = 0xA0;

/// Coraza's `compressWhitespace`: the flag is set when a run was shortened or its first byte was not a space
/// (`:36-44`). Both change the bytes, and nothing else does, so it is set exactly when the output differs.
pub(super) fn compress_whitespace(input: &[u8]) -> Transformed<'_> {
    let is_space =
        |rune: &Rune| is_latin_space(rune.ch) || input.get(rune.at).copied() == Some(RAW_NBSP);
    let mut runes = Runes::new(input);
    // The first whitespace (:13-18); the bytes before it are the output's start.
    let Some(first) = runes.find(&is_space) else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut in_whitespace = false;
    for rune in std::iter::once(first).chain(runes) {
        if !is_space(&rune) {
            in_whitespace = false;
        } else if in_whitespace {
            // The rest of a run is dropped (:36-38).
            rewrite.replace(rune.at, rune.end(), b"");
        } else {
            in_whitespace = true;
            if rune.ch != ' ' {
                rewrite.replace(rune.at, rune.end(), b" ");
            }
        }
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

/// The ASCII whitespace plus `U+0085` and `U+00A0` (`:76-82`).
const fn is_latin_space(rune: char) -> bool {
    matches!(
        rune,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}'
    )
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = compress_whitespace(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn a_run_becomes_one_space() {
        assert_eq!(run(b"a  \t\n b"), (b"a b".to_vec(), true));
        assert_eq!(run(b"\t"), (b" ".to_vec(), true));
        assert_eq!(run(b"a\x0b\x0c\rb"), (b"a b".to_vec(), true));
    }

    #[test]
    fn single_spaces_are_borrowed_and_unflagged() {
        let out = compress_whitespace(b"a b c ");
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert!(!out.changed);
    }

    #[test]
    fn nel_and_nbsp_are_whitespace_whole() {
        assert_eq!(run("a\u{85}\u{a0} b".as_bytes()), (b"a b".to_vec(), true));
        // `à` is C3 A0: its trailing byte is not a stray 0xA0 (:29-33).
        assert_eq!(
            run("\u{e0}".as_bytes()),
            ("\u{e0}".as_bytes().to_vec(), false)
        );
        assert!(!run("\u{4f60}".as_bytes()).1);
    }

    #[test]
    fn a_raw_a0_byte_is_whitespace_and_other_invalid_bytes_are_kept() {
        assert_eq!(run(b"SELECT\xa01"), (b"SELECT 1".to_vec(), true));
        assert_eq!(run(b"a\xff  b"), (b"a\xff b".to_vec(), true));
        // A raw 0x85 is not whitespace (:65-67).
        assert_eq!(run(b"a\x85b"), (b"a\x85b".to_vec(), false));
    }

    #[test]
    fn a_leading_run_is_compressed_too() {
        assert_eq!(run(b"  a"), (b" a".to_vec(), true));
    }
}
