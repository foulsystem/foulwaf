// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `urlDecodeUni`: `%XX`, `%uXXXX` and `+`.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/url_decode_uni.go:10-148`, with the table of
//! `unicode_bestfit.go` (`best_fit.rs`); see `NOTICE` (D24).
//!
//! Go decodes in place into a copy of the input, shifting the bytes after each escape; here the input is read and the
//! decoded bytes are the edits of a [`Rewriter`], so the bytes between escapes are copied once, and not at all when
//! no escape decodes. What decodes is the same as in Go.

use std::num::NonZeroUsize;

use super::best_fit::BEST_FIT_ASCII;
use super::go::Rewriter;
use super::{Transformed, find_byte, hex_nibble};
use crate::step::{ONE, SIX, THREE, TWO};

/// Coraza's `urlDecodeUni` (`url_decode_uni.go:10-21`): the flag is set when an escape decoded or a `+` became a
/// space (`:48-51`). An invalid or truncated `%` sequence "decodes to itself" and leaves it unset.
pub(super) fn url_decode_uni(input: &[u8]) -> Transformed<'_> {
    let (percent_at, plus_at) = (find_byte(input, b'%'), find_byte(input, b'+'));
    let Some(pos) = percent_at.into_iter().chain(plus_at).min() else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut i = pos;
    while let Some(&ch) = input.get(i) {
        let len = match ch {
            b'+' => {
                rewrite.replace(i, i.saturating_add(1), b" ");
                ONE
            }
            b'%' => percent(input, i, &mut rewrite),
            _ => ONE,
        };
        i = i.saturating_add(len.get());
    }
    let changed = rewrite.edited();
    Transformed {
        value: rewrite.finish(),
        changed,
    }
}

/// The `%` at `i` (`url_decode_uni.go:92-143`): decodes it into `rewrite` when it starts a valid escape. Returns
/// how many bytes it consumed.
fn percent(input: &[u8], i: usize, rewrite: &mut Rewriter<'_>) -> NonZeroUsize {
    let at = |offset: usize| input.get(i.saturating_add(offset)).copied();
    let end = |len: NonZeroUsize| i.saturating_add(len.get());
    if matches!(at(1), Some(b'u' | b'U')) {
        // IIS-specific %u encoding (:94). `i+5 < inputLen` (:95) is "the byte at i+5 exists".
        if let (Some(h2), Some(h3), Some(h4), Some(h5)) = (
            at(2).and_then(hex_nibble),
            at(3).and_then(hex_nibble),
            at(4).and_then(hex_nibble),
            at(5).and_then(hex_nibble),
        ) {
            let code = [h2, h3, h4, h5].into_iter().fold(0_u16, |code, nibble| {
                (code << 4).saturating_add(u16::from(nibble))
            });
            let decoded = best_fit(code).unwrap_or_else(|| {
                // The lower byte, ignoring the higher one (:105-107), plus 0x20 for full width ASCII
                // (U+FF01-U+FF5E, :109-112).
                let low = (h4 << 4).saturating_add(h5);
                if low > 0x00 && low < 0x5f && h2 == 15 && h3 == 15 {
                    low.saturating_add(0x20)
                } else {
                    low
                }
            });
            rewrite.replace(i, end(SIX), &[decoded]);
            return SIX;
        }
        // Invalid or truncated %u escape: "%u" stays as it is (:121-126).
        return TWO;
    }
    // Standard URL encoding (:129-140): `i+2 < inputLen` is "the byte at i+2 exists".
    if let (Some(h1), Some(h2)) = (at(1).and_then(hex_nibble), at(2).and_then(hex_nibble)) {
        rewrite.replace(
            i,
            i.saturating_add(THREE.get()),
            &[(h1 << 4).saturating_add(h2)],
        );
        return THREE;
    }
    // Not a valid (or truncated) encoding, skip this '%' (:141-144).
    ONE
}

/// `unicodeBestFitASCII[code]` (`url_decode_uni.go:102`).
fn best_fit(code: u16) -> Option<u8> {
    BEST_FIT_ASCII
        .binary_search_by_key(&code, |&(key, _)| key)
        .ok()
        .and_then(|index| BEST_FIT_ASCII.get(index))
        .map(|&(_, byte)| byte)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = url_decode_uni(input);
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn decodes_percent_plus_and_unicode_escapes() {
        assert_eq!(run(b"a%41+b%u0042"), (b"aA bB".to_vec(), true));
        assert_eq!(run(b"%U0043"), (b"C".to_vec(), true));
        // The first of the two decides where the decoding starts; either may be absent.
        assert_eq!(run(b"a+b"), (b"a b".to_vec(), true));
        assert_eq!(run(b"a+b%41"), (b"a bA".to_vec(), true));
    }

    #[test]
    fn a_best_fit_code_wins_over_the_low_byte() {
        // U+2018 LEFT SINGLE QUOTATION MARK is `'` in the table, whose low byte is 0x18.
        assert_eq!(run(b"%u2018"), (b"'".to_vec(), true));
        // U+00A0 is a space.
        assert_eq!(run(b"%u00a0"), (b" ".to_vec(), true));
    }

    #[test]
    fn a_code_outside_the_table_keeps_its_low_byte() {
        assert_eq!(run(b"%u4142"), (b"B".to_vec(), true));
        // Full width ASCII adds 0x20 to a low byte in 0x01..0x5e (:109-112): U+FF21 is the capital A.
        assert_eq!(run(b"%uff21"), (b"A".to_vec(), true));
        // The low byte 0x00 and 0x5f stay.
        assert_eq!(run(b"%uff00%uff5f"), (b"\0_".to_vec(), true));
    }

    #[test]
    fn invalid_and_truncated_escapes_stay_and_leave_the_flag_unset() {
        for input in [
            &b"%"[..],
            b"%4",
            b"%zz",
            b"%u",
            b"%u004",
            b"%u00zz",
            b"%uzzzz",
            b"100%",
            b"a%u123",
        ] {
            let out = url_decode_uni(input);
            assert_eq!(out.value.as_ref(), input);
            assert!(!out.changed, "{input:?}");
            assert!(matches!(out.value, Cow::Borrowed(_)));
        }
    }

    #[test]
    fn the_u_escape_swallows_its_prefix_even_when_invalid() {
        // "%u" is copied and the scan resumes after it, so the hex digits that follow are plain text.
        assert_eq!(run(b"%uzz%41"), (b"%uzzA".to_vec(), true));
        // `%u41` is too short for %u; the "%u" is skipped and "41" is text, not %XX.
        assert_eq!(run(b"%u41"), (b"%u41".to_vec(), false));
    }

    #[test]
    fn a_percent_escape_needs_two_hex_digits_after_it() {
        assert_eq!(run(b"%41"), (b"A".to_vec(), true));
        assert_eq!(run(b"%4%41"), (b"%4A".to_vec(), true));
        assert_eq!(run(b"%%41"), (b"%A".to_vec(), true));
        assert_eq!(run(b"%2541"), (b"%41".to_vec(), true));
    }

    /// Every `%uXXXX` code point, in both cases of hex digits, alone and between other bytes.
    #[test]
    fn every_unicode_escape_matches_coraza() {
        let mut count = 0_usize;
        for code in 0..=u16::MAX {
            for input in [format!("%u{code:04x}"), format!("a%u{code:04X}+%41")] {
                let out = url_decode_uni(input.as_bytes());
                foulwaf_oracle_client::assert_transform_parity(
                    "urlDecodeUni",
                    input.as_bytes(),
                    &out.value,
                );
                count += 1;
            }
        }
        eprintln!("urlDecodeUni: {count} generated escapes identical to Coraza");
    }

    #[test]
    fn the_table_is_sorted() {
        assert!(BEST_FIT_ASCII.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }
}
