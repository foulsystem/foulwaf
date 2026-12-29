// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `nulls`: `removeNulls` and `replaceNulls`.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/remove_nulls.go:11-14` and
//! `replace_nulls.go:8-11`, which call Go's `strings.ReplaceAll`; see `NOTICE` (D24).

use super::Transformed;
use super::go::Rewriter;

/// Coraza's `removeNulls`: the flag is `len(data) != len(transformedData)` (`remove_nulls.go:13`).
pub(super) fn remove_nulls(input: &[u8]) -> Transformed<'_> {
    replace_nulls_with(input, b"")
}

/// Coraza's `replaceNulls`: the flag is `data != transformedData` (`replace_nulls.go:10`).
pub(super) fn replace_nulls(input: &[u8]) -> Transformed<'_> {
    replace_nulls_with(input, b" ")
}

/// `strings.ReplaceAll(data, "\x00", with)`. Both flags are set exactly when a NUL was there.
fn replace_nulls_with<'input>(input: &'input [u8], with: &[u8]) -> Transformed<'input> {
    if !input.contains(&0) {
        return Transformed::unchanged(input);
    }
    let mut rewrite = Rewriter::new(input);
    for (at, _) in input.iter().enumerate().filter(|&(_, &byte)| byte == 0) {
        rewrite.replace(at, at.saturating_add(1), with);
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

    #[test]
    fn remove_drops_every_nul() {
        let out = remove_nulls(b"\0a\0\0b\0");
        assert_eq!((out.value.as_ref(), out.changed), (&b"ab"[..], true));
    }

    #[test]
    fn replace_turns_every_nul_into_a_space() {
        let out = replace_nulls(b"\0a\0\0b\0");
        assert_eq!((out.value.as_ref(), out.changed), (&b" a  b "[..], true));
    }

    #[test]
    fn without_a_nul_the_input_is_borrowed_and_unflagged() {
        for out in [remove_nulls(b"ab"), replace_nulls(b"ab")] {
            assert!(matches!(out.value, Cow::Borrowed(_)));
            assert!(!out.changed);
        }
    }
}
