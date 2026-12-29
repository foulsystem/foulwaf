// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `removeWhitespace`: every Unicode whitespace character and every raw `0xA0` byte is dropped.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/remove_whitespace.go:14-35`; see `NOTICE` (D24).
//!
//! Every other byte is copied as it is, invalid UTF-8 included. A raw `0xA0` byte is Latin-1's non-breaking space
//! (GHSA-q2jg); inside a valid UTF-8 sequence it is never at a rune's start, so `à` (`C3 A0`) stays.

use super::Transformed;
use super::compress_whitespace::RAW_NBSP;
use super::go::{Rewriter, Runes};

/// Coraza's `removeWhitespace`: the flag is set when a whitespace character was found (`:15-19`).
pub(super) fn remove_whitespace(input: &[u8]) -> Transformed<'_> {
    let mut rewrite = Rewriter::new(input);
    let mut runes = Runes::new(input);
    while let Some(rune) = runes.next_not_graphic() {
        // `unicode.IsSpace` (go1.26.1 `unicode/graphic.go:128`) is Unicode's `White_Space`, as `char::is_whitespace`.
        if rune.ch.is_whitespace() || input.get(rune.at).copied() == Some(RAW_NBSP) {
            rewrite.replace(rune.at, rune.end(), b"");
        }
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
        let out = remove_whitespace(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn drops_ascii_and_unicode_whitespace() {
        assert_eq!(run(b" a\tb\nc\x0b\x0c\r "), (b"abc".to_vec(), true));
        assert_eq!(
            run("a\u{85}\u{a0}\u{1680}\u{2000}\u{2028}\u{3000}b".as_bytes()),
            (b"ab".to_vec(), true)
        );
    }

    /// One pass reads the input once: dropping a byte can join its neighbours into a whitespace character, which
    /// stays (`remove_whitespace.go:24-34` v3.9.0 decodes the input as it was, and never the output). The outputs
    /// are the oracle's (`C2 20 85` to `C2 85`, `C2 85` to nothing), so the transformation is not idempotent.
    #[test]
    fn remove_whitespace_joins_neighbours_into_whitespace() {
        assert_eq!(run(&[0xc2, 0x20, 0x85]), (vec![0xc2, 0x85], true));
        assert_eq!(run(&[0xc2, 0x85]), (Vec::new(), true));
        // The same shapes whose neighbours do not join stay put.
        assert_eq!(run(&[0xc2, 0x20]), (vec![0xc2], true));
        assert_eq!(run(&[0xff, 0x20]), (vec![0xff], true));
        assert_eq!(run(&[0x85]), (vec![0x85], false));
        assert_eq!(run(&[0xc3, 0x20, 0xa0]), (vec![0xc3], true));
    }

    #[test]
    fn no_whitespace_is_borrowed_and_unflagged() {
        let out = remove_whitespace("a\u{fffd}b".as_bytes());
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert!(!out.changed);
    }

    #[test]
    fn a_raw_a0_byte_goes_and_other_invalid_bytes_stay() {
        assert_eq!(run(b"SELECT\xa01"), (b"SELECT1".to_vec(), true));
        assert_eq!(run(b"a\xffb"), (b"a\xffb".to_vec(), false));
        assert_eq!(run(b"a \xffb"), (b"a\xffb".to_vec(), true));
        // `à` is C3 A0: its trailing byte is not a raw 0xA0.
        assert_eq!(
            run("\u{e0}".as_bytes()),
            ("\u{e0}".as_bytes().to_vec(), false)
        );
    }
}
