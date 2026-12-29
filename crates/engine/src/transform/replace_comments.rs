// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `replaceComments`: C comments become one space each.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/replace_comments.go:6-47`; see `NOTICE` (D24).
//!
//! Go copies the input and compacts it in place; here each comment is one edit of a [`Rewriter`], so the input is
//! not copied when it holds no `/*`.

use super::Transformed;
use super::go::Rewriter;

/// Coraza's `replaceComments` (`replace_comments.go:6-9`): `/* ... */` becomes a space, and a comment that is never
/// closed becomes one space up to the end (`:41-44`). The flag is set when a `/*` opens a comment (`:22`), closed or
/// not; a stray `*/` outside a comment is text.
pub(super) fn replace_comments(input: &[u8]) -> Transformed<'_> {
    if !input.contains(&b'/') {
        return Transformed::unchanged(input);
    }
    let mut rewrite = Rewriter::new(input);
    // The positions of the pairs of bytes, which each search consumes up to its hit: a comment is never read twice.
    let mut pairs = input.windows(2).enumerate();
    // Outside a comment `/*` opens one (:20-23), inside it `*/` closes it (:30-34); `*/` found from the first byte
    // after the opener, so `/*/` is not closed.
    while let Some((open, _)) = pairs.find(|&(_, pair)| pair == b"/*") {
        // Skip the `*` of the opener, which `*/` must not reuse.
        pairs.next();
        if let Some((close, _)) = pairs.find(|&(_, pair)| pair == b"*/") {
            rewrite.replace(open, close.saturating_add(2), b" ");
            // Skip the `/` of the closer, which the next `/*` must not reuse.
            pairs.next();
        } else {
            rewrite.replace(open, input.len(), b" ");
            break;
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
        let out = replace_comments(input);
        (out.value.into_owned(), out.changed)
    }

    /// `testdata/replaceComments.json`, whose `ret` is the flag.
    #[test]
    fn coraza_cases() {
        for (input, want, changed) in [
            (&b""[..], &b""[..], false),
            (b"TestCase", b"TestCase", false),
            (b"Test\0Case", b"Test\0Case", false),
            (b"/* TestCase */", b" ", true),
            (b"/*TestCase*/", b" ", true),
            (b"/* TestCase*/", b" ", true),
            (b"/*TestCase */", b" ", true),
            (b"Before/* TestCase */After", b"Before After", true),
            (b"Before /* TestCase */ After", b"Before   After", true),
            (b"/* Test\\nCase */", b" ", true),
            (b"/* Test\r\nCase */", b" ", true),
            (b"/* Test\nCase */", b" ", true),
            (b"/* Test\rCase */", b" ", true),
            (b"Before/* Test\r\nCase ", b"Before ", true),
            (b"Before /* Test\nCase ", b"Before  ", true),
            (b"Test\r\nCase */After", b"Test\r\nCase */After", false),
            (b"Test\nCase */ After", b"Test\nCase */ After", false),
        ] {
            assert_eq!(run(input), (want.to_vec(), changed), "{input:?}");
        }
    }

    #[test]
    fn comments_do_not_nest_and_the_opener_is_not_its_own_closer() {
        // The first `*/` closes; the rest is text.
        assert_eq!(run(b"/* a /* b */ c */"), (b"  c */".to_vec(), true));
        // `/*/` has no `*/` after its opener: it runs to the end.
        assert_eq!(run(b"a/*/b"), (b"a ".to_vec(), true));
        assert_eq!(run(b"a/**/b"), (b"a b".to_vec(), true));
        assert_eq!(run(b"a/*"), (b"a ".to_vec(), true));
        assert_eq!(run(b"a/**/b/*c*/d"), (b"a b d".to_vec(), true));
    }

    #[test]
    fn a_lone_slash_star_pair_in_the_wrong_order_is_text() {
        let out = replace_comments(b"*/ /");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
    }
}
