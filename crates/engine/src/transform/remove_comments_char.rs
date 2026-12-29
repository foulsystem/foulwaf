// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `removeCommentsChar`: the characters that open or close a comment.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/remove_comments_char.go:8-46`; see `NOTICE`
//! (D24).
//!
//! Go copies what stays into a new buffer; here each removed sequence is one edit of a [`Rewriter`].

use super::Transformed;
use super::go::Rewriter;

/// The sequences Go removes, in the order its `switch` tests them (`remove_comments_char.go:14-39`): `/*`, `*/`,
/// `<!--`, `-->`, `--` and `#`. `-->` comes before `--` for the same reason as in Go.
const REMOVED: [&[u8]; 6] = [b"/*", b"*/", b"<!--", b"-->", b"--", b"#"];

/// Coraza's `removeCommentsChar` (`remove_comments_char.go:8-46`): the flag is set when a sequence was removed
/// (`:16`, `:19`, `:28`, `:33`, `:36`, `:39`). `/* x */` loses only its delimiters.
pub(super) fn remove_comments_char(input: &[u8]) -> Transformed<'_> {
    let mut rewrite = Rewriter::new(input);
    let mut i = 0;
    // Each search starts at the first byte of one of `REMOVED`: most bytes start none (D265).
    while let Some(offset) = input.get(i..).and_then(|rest| {
        rest.iter()
            .position(|byte| matches!(byte, b'/' | b'*' | b'<' | b'-' | b'#'))
    }) {
        i = i.saturating_add(offset);
        let rest = input.get(i..).unwrap_or_default();
        if let Some(removed) = REMOVED.iter().find(|removed| rest.starts_with(removed)) {
            let end = i.saturating_add(removed.len());
            rewrite.replace(i, end, b"");
            i = end;
        } else {
            i = i.saturating_add(1);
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
        let out = remove_comments_char(input);
        (out.value.into_owned(), out.changed)
    }

    /// `testdata/removeCommentsChar.json`. Its `ret` is 1 even where nothing is removed, and Coraza's harness reads
    /// it only for the two path transformations (`transformations_test.go:67-75`), so the flag is checked here from
    /// the Go function instead.
    #[test]
    fn coraza_cases() {
        for (input, want, changed) in [
            (&b""[..], &b""[..], false),
            (b"TestCase", b"TestCase", false),
            (b"Test\0Case", b"Test\0Case", false),
            (b"/* TestCase */", b" TestCase ", true),
            (b"/*TestCase*/", b"TestCase", true),
            (b"/* TestCase*/", b" TestCase", true),
            (b"/*TestCase */", b"TestCase ", true),
            (b"Before/* TestCase */After", b"Before TestCase After", true),
            (
                b"Before /* TestCase */ After",
                b"Before  TestCase  After",
                true,
            ),
            (b"/* Test\\nCase */", b" Test\\nCase ", true),
            (b"/* Test\r\nCase */", b" Test\r\nCase ", true),
            (b"Before/* Test\r\nCase ", b"Before Test\r\nCase ", true),
            (b"Test\r\nCase */After", b"Test\r\nCase After", true),
            (b"Test\nCase */ After", b"Test\nCase  After", true),
        ] {
            assert_eq!(run(input), (want.to_vec(), changed), "{input:?}");
        }
    }

    #[test]
    fn each_sequence_is_removed_and_the_longest_dash_form_wins() {
        assert_eq!(run(b"a<!--b-->c"), (b"abc".to_vec(), true));
        assert_eq!(run(b"a--b"), (b"ab".to_vec(), true));
        assert_eq!(run(b"a---b"), (b"a-b".to_vec(), true));
        assert_eq!(run(b"a--->b"), (b"a->b".to_vec(), true));
        assert_eq!(run(b"a#b#"), (b"ab".to_vec(), true));
        // `<!-` is not an opener, and `-` alone stays.
        assert_eq!(run(b"<!- a-b"), (b"<!- a-b".to_vec(), false));
    }

    #[test]
    fn removal_does_not_rescan_what_it_joins() {
        // `/` `*` split by a removed `#` are not a `/*` afterwards.
        assert_eq!(run(b"/#*"), (b"/*".to_vec(), true));
        assert_eq!(run(b"/**/"), (b"".to_vec(), true));
    }

    #[test]
    fn an_input_without_one_is_borrowed() {
        let out = remove_comments_char(b"plain / * - text");
        assert!(!out.changed);
        assert!(matches!(out.value, Cow::Borrowed(_)));
    }
}
