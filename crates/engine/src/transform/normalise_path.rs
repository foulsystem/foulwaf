// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `normalizePath`: `path.Clean` that keeps a trailing slash.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/normalise_path.go:11-31`, on the port of
//! Go's `path.Clean` in `go_path.rs`; see `NOTICE` (D24). Coraza registers it as `normalisePath` and
//! `normalizePath`.

use std::borrow::Cow;

use super::Transformed;
use super::go_path::{Cleaned, clean};

/// Coraza's `normalisePath`: the flag is set when the output differs from the input, and also when the path
/// cleans to `.`, which gives the empty string (`:18-20`).
pub(super) fn normalise_path(data: &[u8]) -> Transformed<'_> {
    if data.is_empty() {
        return Transformed::unchanged(data);
    }
    let cleaned = clean(data);
    let bytes = cleaned.bytes(data);
    if bytes == b"." {
        return Transformed {
            value: Cow::Borrowed(data.get(..0).unwrap_or_default()),
            changed: true,
        };
    }
    // A trailing separator stays, except for the root, and so does the one a rooted path's final `.` or `..`
    // segment names (:21-29, GHSA-jmf7).
    let keeps_slash = data.last() == Some(&b'/')
        || (data.first() == Some(&b'/') && (data.ends_with(b"/.") || data.ends_with(b"/..")));
    let value = if keeps_slash && bytes != b"/" {
        with_slash(data, cleaned)
    } else {
        match cleaned {
            Cleaned::Dot => Cow::Borrowed(data.get(..0).unwrap_or_default()),
            Cleaned::Prefix(len) => Cow::Borrowed(data.get(..len).unwrap_or_default()),
            Cleaned::Owned(owned) => Cow::Owned(owned),
        }
    };
    Transformed::compared(data, value)
}

/// `clean + "/"`, borrowed from `data` when the slash that follows the clean prefix is already there.
fn with_slash(data: &[u8], cleaned: Cleaned) -> Cow<'_, [u8]> {
    match cleaned {
        Cleaned::Prefix(len) if data.get(len) == Some(&b'/') => {
            Cow::Borrowed(data.get(..len.saturating_add(1)).unwrap_or_default())
        }
        other => {
            let mut owned = other.bytes(data).to_vec();
            owned.push(b'/');
            Cow::Owned(owned)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> (Vec<u8>, bool) {
        let out = normalise_path(input.as_bytes());
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn cleans_dots_and_slashes() {
        assert_eq!(run("/a/./b//c/../d"), (b"/a/b/d".to_vec(), true));
        assert_eq!(
            run("../../etc/passwd"),
            (b"../../etc/passwd".to_vec(), false)
        );
        assert_eq!(run("/../etc"), (b"/etc".to_vec(), true));
    }

    #[test]
    fn a_trailing_slash_stays_except_for_the_root() {
        assert_eq!(run("/a/b/"), (b"/a/b/".to_vec(), false));
        assert_eq!(run("/a//"), (b"/a/".to_vec(), true));
        assert_eq!(run("/a/b/.."), (b"/a/".to_vec(), true));
        assert_eq!(run("/a/b/."), (b"/a/b/".to_vec(), true));
        assert_eq!(run("/a/.."), (b"/".to_vec(), true));
        assert_eq!(run("/."), (b"/".to_vec(), true));
        // Only a rooted path keeps it, and only after a whole `.` or `..` segment.
        assert_eq!(run("a/b/.."), (b"a".to_vec(), true));
        assert_eq!(run("/a/b..."), (b"/a/b...".to_vec(), false));
        assert_eq!(run("/a/b/../"), (b"/a/".to_vec(), true));
        assert_eq!(run("//"), (b"/".to_vec(), true));
        assert_eq!(run("/"), (b"/".to_vec(), false));
    }

    #[test]
    fn a_path_that_cleans_to_dot_is_empty_and_flagged() {
        assert_eq!(run("."), (Vec::new(), true));
        assert_eq!(run("a/.."), (Vec::new(), true));
        assert_eq!(run("./"), (Vec::new(), true));
    }

    #[test]
    fn empty_input_is_unflagged() {
        assert_eq!(run(""), (Vec::new(), false));
    }

    #[test]
    fn an_unchanged_path_is_borrowed() {
        let out = normalise_path(b"/a/b/");
        assert!(matches!(out.value, Cow::Borrowed(_)));
        let out = normalise_path(b"/a//");
        assert!(matches!(out.value, Cow::Borrowed(b"/a/")));
        let out = normalise_path(b"/a/b/..");
        assert!(matches!(out.value, Cow::Borrowed(b"/a/")));
    }
}
