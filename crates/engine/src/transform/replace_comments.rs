//! `replaceComments`: C comments become one space each.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/replace_comments.go:6-47`; see `NOTICE` (D24).
//!
//! Go copies the input and compacts it in place; here each comment is one edit of a [`Rewriter`], so the input is
//! not copied when it holds no `/*`.

use super::Transformed;
use super::go::Rewriter;

/// Coraza's `replaceComments` (`replace_comments.go:6-9`): `/* ... */` becomes a space, and a comment that is never
/// closed becomes one space up to the end (`:41-44`). The flag is set when a `/*` opens a comment (`:22`), closed or
/// not; a stray `*/` outside a comment is text.
pub(super) fn replace_comments(input: &[u8]) -> Transformed<'_> {
    let mut rewrite = Rewriter::new(input);
    let mut i = 0;
    // Outside a comment `/*` opens one (:20-23), inside it `*/` closes it (:30-34); `*/` found from the first byte
    // after the opener, so `/*/` is not closed.
    while let Some(open) = find(input, i, *b"/*") {
        let body = open.saturating_add(2);
        if let Some(close) = find(input, body, *b"*/") {
            let end = close.saturating_add(2);
            rewrite.replace(open, end, b" ");
            i = end;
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

/// The offset of the first `pair` that starts at or after `from`.
fn find(input: &[u8], from: usize, pair: [u8; 2]) -> Option<usize> {
    input
        .get(from..)?
        .windows(2)
        .position(|window| window == pair.as_slice())
        .map(|offset| offset.saturating_add(from))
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
