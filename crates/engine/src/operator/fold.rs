// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folded copy of a value, which the byte regex of an `@rx` reads as Go's regex reads characters (D203).
//!
//! Go reads a value as runes: a UTF-8 character is one, and each byte of an invalid sequence is U+FFFD. Every class of
//! the pattern an `@rx` folds takes all the bytes from 0x80 to 0xFF or none (`compile/runes.rs`), so the byte regex reads
//! the same characters in a copy of the value where each one, valid or not, is the single byte 0xFF: [`fold`].
//! [`unfold`] maps a position of the copy back to the value, for the groups of a match.
//!
//! [`Folds`] keeps the copies of a transaction.

use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::ops::Range;

use crate::compile::ir::TransformationChainId;
use crate::transform::{IdHasher, ValueId};

/// The byte a character of 0x80 or above, and each invalid byte, is in the folded copy.
const NON_ASCII: u8 = 0xFF;

/// Names the value an `@rx` reads, as the transform cache does (D55): the value the state stored, and the chain that
/// changed it. The state gives every value it stores a new [`ValueId`], and a write to `TX` a new one for the key, so
/// the pair always names the same bytes within a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FoldKey {
    /// The chain whose result the `@rx` reads; `None` when it reads the stored value itself, because the chain is empty
    /// or left the value as it is, so that all those chains share one copy.
    pub(crate) chain: Option<TransformationChainId>,
    pub(crate) value: ValueId,
}

/// The folded copies of one transaction's values, built when an `@rx` first reads a value that is not ASCII, then
/// read by every other `@rx` that reads the same [`FoldKey`] (D203).
///
/// An entry is never changed or evicted: a rewritten value has a new [`ValueId`], so nothing asks for the old one
/// again, and the whole is dropped with the transaction. A read with no key (a value computed for the selection,
/// each candidate of `multiMatch`) folds into `scratch`, which the next such read overwrites.
///
/// The arena only appends, so a transaction holds the **sum** of its copies, not the largest: one per distinct key it
/// read as characters, each at most as long as its value, and every write of a `TX` variable, capture or `MATCHED_VAR`
/// makes a new value. `Folds` belongs to the transaction (`Flow::new`), so nothing stays warm from one transaction to
/// the next; within one, the arena and the map grow by doubling, and the later reads of a key allocate nothing. D203
/// gives the peaks measured.
#[derive(Debug, Default)]
pub(crate) struct Folds {
    /// The copies, one after the other.
    arena: Vec<u8>,
    /// Where each key's copy is in `arena`.
    spans: HashMap<FoldKey, Range<usize>, BuildHasherDefault<IdHasher>>,
    /// The copy of a value with no key.
    scratch: Vec<u8>,
}

impl Folds {
    /// Whether the copy of `key`'s value exists, for the tests of D210: a pattern that rejects a value first leaves none.
    #[cfg(test)]
    pub(crate) fn holds(&self, key: Option<FoldKey>) -> bool {
        key.is_some_and(|key| self.spans.contains_key(&key))
    }

    /// The folded copy of `value`, made the first time `key` is read.
    pub(crate) fn of(&mut self, key: Option<FoldKey>, value: &[u8]) -> &[u8] {
        let Some(key) = key else {
            self.scratch.clear();
            fold(value, &mut self.scratch);
            return &self.scratch;
        };
        let span = self.spans.entry(key).or_insert_with(|| {
            let start = self.arena.len();
            fold(value, &mut self.arena);
            start..self.arena.len()
        });
        self.arena.get(span.clone()).unwrap_or_default()
    }
}

/// Appends to `out` what the byte regex reads of `value`: one byte per character, or per invalid byte, of the value
/// (D203). An ASCII byte stays; the others are [`NON_ASCII`]. Decoded by hand, not with `utf8_chunks` (D208).
fn fold(value: &[u8], out: &mut Vec<u8>) {
    out.reserve(value.len());
    let mut rest = value;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte.is_ascii() {
            out.push(byte);
            rest = tail;
        } else if matches!(byte, 0xC2..=0xF4) {
            out.push(NON_ASCII);
            rest = tail.get(continuation_len(rest)..).unwrap_or_default();
        } else {
            // Never the start of a well-formed sequence: one invalid byte, and the common one in a value that is not text.
            out.push(NON_ASCII);
            rest = tail;
        }
    }
}

/// The number of bytes that follow the first of `bytes` in the character it starts, as Go reads it: 1 to 3 for a
/// well-formed UTF-8 sequence (Unicode's Table 3-7: no overlong form, no surrogate, nothing above U+10FFFF), and 0 for
/// an ASCII byte and for each byte of an invalid sequence, which Go reads as U+FFFD one by one. A character is one byte
/// and these: it always advances (D208).
#[inline]
const fn continuation_len(bytes: &[u8]) -> usize {
    match bytes {
        [0xC2..=0xDF, 0x80..=0xBF, ..] => 1,
        [0xE0, 0xA0..=0xBF, 0x80..=0xBF, ..]
        | [0xE1..=0xEC | 0xEE..=0xEF, 0x80..=0xBF, 0x80..=0xBF, ..]
        | [0xED, 0x80..=0x9F, 0x80..=0xBF, ..] => 2,
        [0xF0, 0x90..=0xBF, 0x80..=0xBF, 0x80..=0xBF, ..]
        | [0xF1..=0xF3, 0x80..=0xBF, 0x80..=0xBF, 0x80..=0xBF, ..]
        | [0xF4, 0x80..=0x8F, 0x80..=0xBF, 0x80..=0xBF, ..] => 3,
        _ => 0,
    }
}

/// The offset in `value` of the character at offset `at` of its folded copy: where it starts, and `value.len()` for
/// the end of the copy. The offsets the regex reports are those of characters, never between the bytes of one.
pub(crate) fn unfold(value: &[u8], at: usize) -> usize {
    let mut offset = 0_usize;
    for _ in 0..at {
        let Some(rest) = value.get(offset..).filter(|rest| !rest.is_empty()) else {
            return value.len();
        };
        offset = offset
            .saturating_add(1)
            .saturating_add(continuation_len(rest));
    }
    offset
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folded(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        fold(value, &mut out);
        out
    }

    fn key(value: u32) -> FoldKey {
        FoldKey {
            chain: None,
            value: ValueId(value),
        }
    }

    /// Go reads `é`, `€` and `😀` as one rune each, and each byte of an invalid sequence as U+FFFD.
    #[test]
    fn a_character_and_an_invalid_byte_are_one_byte() {
        assert_eq!(folded(b"abc"), b"abc");
        assert_eq!(folded("aé€😀b".as_bytes()), b"a\xff\xff\xffb");
        assert_eq!(folded(b"a\xa0b"), b"a\xffb", "a lone continuation byte");
        assert_eq!(
            folded(b"\xe2\x82"),
            b"\xff\xff",
            "a truncated character, two runes in Go"
        );
        assert_eq!(folded(b"\xc0\xaf"), b"\xff\xff", "an overlong one");
        assert_eq!(folded(b"\xed\xa0\x80"), b"\xff\xff\xff", "a surrogate");
        assert_eq!(folded(b""), b"");
    }

    /// D208: the copy and the character starts are those of the standard library's `utf8_chunks`: each character of a valid
    /// chunk, and each invalid byte, is one byte of the copy and starts at its offset in the value. Every string of up
    /// to four bytes from the bytes at the edges of each range of Table 3-7, alone and between an ASCII byte on each
    /// side, so that a decoder that reads past, or short of, the end of a character shows.
    #[test]
    fn the_copy_and_the_starts_are_those_of_the_standard_readers_chunks() {
        /// The copy, and the offset of each character's start followed by the length of the value.
        fn reference(value: &[u8]) -> (Vec<u8>, Vec<usize>) {
            let mut copy = Vec::new();
            let mut starts = Vec::new();
            let mut offset = 0;
            for chunk in value.utf8_chunks() {
                for character in chunk.valid().chars() {
                    starts.push(offset);
                    copy.push(if character.is_ascii() {
                        character as u8
                    } else {
                        NON_ASCII
                    });
                    offset += character.len_utf8();
                }
                for _ in chunk.invalid() {
                    starts.push(offset);
                    copy.push(NON_ASCII);
                    offset += 1;
                }
            }
            starts.push(offset);
            (copy, starts)
        }
        fn check(value: &[u8]) {
            let (copy, starts) = reference(value);
            assert_eq!(folded(value), copy, "{value:?}");
            let unfolded: Vec<usize> = (0..=copy.len()).map(|at| unfold(value, at)).collect();
            assert_eq!(unfolded, starts, "{value:?}");
            assert_eq!(unfold(value, copy.len() + 1), value.len(), "{value:?}");
        }
        let bytes = [
            b'a', 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1,
            0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xFF,
        ];
        let mut values: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..4 {
            values = values
                .iter()
                .flat_map(|value| {
                    bytes.iter().map(move |&byte| {
                        let mut longer = value.clone();
                        longer.push(byte);
                        longer
                    })
                })
                .collect();
            for value in &values {
                check(value);
                check(&[b"a", value.as_slice(), b"b"].concat());
            }
        }
    }

    #[test]
    fn unfold_is_the_start_of_the_character() {
        let value = "aé€b".as_bytes();
        let starts: Vec<usize> = (0..=4).map(|at| unfold(value, at)).collect();
        assert_eq!(starts, [0, 1, 3, 6, 7]);
        let value = b"a\xa0\xc3\xa9\xffb";
        let starts: Vec<usize> = (0..=5).map(|at| unfold(value, at)).collect();
        assert_eq!(starts, [0, 1, 2, 4, 5, 6]);
        assert_eq!(unfold(value, 99), value.len());
    }

    /// Every string of up to four bytes from a set that holds each kind of byte: each position of the copy maps back
    /// to a strictly later offset of the value, and the end of the copy to its end, so no group cuts a character.
    #[test]
    fn unfold_is_strictly_increasing_and_ends_at_the_end_of_the_value() {
        let bytes = [
            b'a', 0x7F, 0x80, 0xA0, 0xBF, 0xC0, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xED, 0xF0, 0xF4,
            0xFF,
        ];
        let mut values: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..4 {
            let longer: Vec<Vec<u8>> = values
                .iter()
                .flat_map(|value| {
                    bytes.iter().map(move |&byte| {
                        let mut longer = value.clone();
                        longer.push(byte);
                        longer
                    })
                })
                .collect();
            for value in &longer {
                let copy = folded(value);
                let starts: Vec<usize> = (0..=copy.len()).map(|at| unfold(value, at)).collect();
                assert!(
                    starts.windows(2).all(|pair| pair[0] < pair[1]),
                    "{value:?}: {starts:?}"
                );
                assert_eq!(starts.last(), Some(&value.len()), "{value:?}");
            }
            values = longer;
        }
    }

    #[test]
    fn a_key_folds_once_and_a_value_with_none_is_overwritten() {
        let mut folds = Folds::default();
        assert_eq!(folds.of(Some(key(1)), "é".as_bytes()), b"\xff");
        // The same key is the same value: the copy is not made again, so a different input is not read.
        assert_eq!(folds.of(Some(key(1)), b"zzz"), b"\xff");
        assert_eq!(folds.of(Some(key(2)), "€€".as_bytes()), b"\xff\xff");
        assert_eq!(folds.of(None, "éé".as_bytes()), b"\xff\xff");
        assert_eq!(folds.of(None, b"\xa0"), b"\xff");
        assert_eq!(folds.of(Some(key(1)), b""), b"\xff");
        assert_eq!(folds.of(Some(key(2)), b""), b"\xff\xff");
    }

    #[test]
    fn a_chain_and_a_value_make_the_key() {
        let mut folds = Folds::default();
        let other = Some(FoldKey {
            chain: Some(TransformationChainId(1)),
            value: ValueId(1),
        });
        assert_eq!(folds.of(Some(key(1)), "é".as_bytes()), b"\xff");
        assert_eq!(folds.of(other, "éé".as_bytes()), b"\xff\xff");
    }
}
