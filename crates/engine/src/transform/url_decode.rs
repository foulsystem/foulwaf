// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `urlDecode`: `%XX` and `+`.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/url_decode.go:10-67`; see `NOTICE` (D24).
//! Go decodes in place; here the decoded bytes are the edits of a [`Rewriter`] (see `url_decode_uni.rs`).

use super::go::Rewriter;
use super::{Transformed, hex_nibble};

/// Coraza's `urlDecode`: the flag is set whenever the input holds a `%` or a `+`, decoded or not
/// (`url_decode.go:12-14`), unlike `urlDecodeUni`'s.
pub(super) fn url_decode(input: &[u8]) -> Transformed<'_> {
    let Some(pos) = input.iter().position(|&byte| byte == b'%' || byte == b'+') else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut i = pos;
    while let Some(&byte) = input.get(i) {
        match byte {
            b'%' => {
                // `i+2 < inputLen` (:31) is "the byte at i+2 exists"; both must be hex (:34).
                let at = |offset: usize| input.get(i.saturating_add(offset)).copied();
                if let (Some(h1), Some(h2)) =
                    (at(1).and_then(hex_nibble), at(2).and_then(hex_nibble))
                {
                    rewrite.replace(i, i.saturating_add(3), &[h1 << 4 | h2]);
                    i = i.saturating_add(3);
                } else {
                    // Not a valid encoding, or not enough bytes: the '%' stays (:40-51).
                    i = i.saturating_add(1);
                }
            }
            b'+' => {
                rewrite.replace(i, i.saturating_add(1), b" ");
                i = i.saturating_add(1);
            }
            _ => i = i.saturating_add(1),
        }
    }
    Transformed {
        value: rewrite.finish(),
        changed: true,
    }
}

/// Kani's proofs (D72): `just kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Every input of up to 4 bytes: no panic, the value never grows, and the flag is Coraza's.
    #[kani::proof]
    #[kani::unwind(6)]
    fn bounded_and_flagged_as_coraza() {
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let input = &bytes[..len];
        let out = url_decode(input);
        assert!(out.value.len() <= input.len());
        assert_eq!(
            out.changed,
            input.iter().any(|&byte| byte == b'%' || byte == b'+')
        );
    }

    /// Every byte: a hex digit's value, nothing else.
    #[kani::proof]
    fn hex_nibble_is_the_hex_digits() {
        let byte: u8 = kani::any();
        let expected = match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        assert_eq!(hex_nibble(byte), expected);
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = url_decode(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn decodes_percent_and_plus() {
        assert_eq!(run(b"a%41+b%2f"), (b"aA b/".to_vec(), true));
        assert_eq!(run(b"%2541"), (b"%41".to_vec(), true));
    }

    #[test]
    fn invalid_sequences_stay_but_the_flag_is_set() {
        for input in [&b"%"[..], b"%4", b"%zz", b"%u0041", b"100%"] {
            let out = url_decode(input);
            assert_eq!(out.value.as_ref(), input);
            assert!(out.changed, "{input:?}: Coraza sets the flag on any % or +");
            assert!(matches!(out.value, Cow::Borrowed(_)));
        }
    }

    #[test]
    fn without_percent_or_plus_nothing_is_flagged() {
        assert_eq!(run(b"plain"), (b"plain".to_vec(), false));
    }
}
