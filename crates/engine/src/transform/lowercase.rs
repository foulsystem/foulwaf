// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `lowercase`: the ASCII letters `A` to `Z` become `a` to `z`; every other byte stays as it is.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/lowercase.go:8-22`; see `NOTICE` (D24).

use std::borrow::Cow;

use super::Transformed;

/// Coraza's `lowerCase`: the flag is set when an ASCII upper case letter is found (`lowercase.go:10-18`).
pub(super) fn lowercase(input: &[u8]) -> Transformed<'_> {
    if input.iter().any(u8::is_ascii_uppercase) {
        Transformed {
            value: Cow::Owned(input.to_ascii_lowercase()),
            changed: true,
        }
    } else {
        Transformed::unchanged(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = lowercase(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn ascii_lowers_and_flags() {
        assert_eq!(run(b"AbC-1"), (b"abc-1".to_vec(), true));
        assert_eq!(run(b"abc"), (b"abc".to_vec(), false));
        assert!(matches!(lowercase(b"abc").value, Cow::Borrowed(_)));
    }

    #[test]
    fn other_bytes_stay_as_they_are() {
        assert_eq!(
            run("\u{c9}\u{130}\u{3a3}x".as_bytes()),
            ("\u{c9}\u{130}\u{3a3}x".as_bytes().to_vec(), false)
        );
        assert_eq!(run(b"A\xFF\xC3\x89"), (b"a\xFF\xC3\x89".to_vec(), true));
    }
}
