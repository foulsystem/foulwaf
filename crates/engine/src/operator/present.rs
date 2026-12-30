// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The bytes a value holds, which tell that an `@rx` cannot match it without running the regex (D265), and that a chain
//! of transformations leaves it alone (D268).
//!
//! The compiler gives each `@rx` the sets of bytes a match must meet (`compile/needs.rs`). A value that holds no byte of
//! one of them has no match. [`Present`] reads each value once per transaction, for all the rules that inspect it.

use std::collections::HashMap;
use std::hash::BuildHasherDefault;

use super::fold::FoldKey;
use crate::transform::IdHasher;

/// A set of bytes, those of 0x80 or above counted as one, with 0x7F: the value and its folded copy (D203), where each
/// non-ASCII character is one 0xFF, have the same set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ByteSet(u128);

impl ByteSet {
    /// The bytes of `value`.
    pub(crate) fn of(value: &[u8]) -> Self {
        // A word for each half: a shift of a `u128` by a variable takes several instructions.
        let (mut low, mut high) = (0_u64, 0_u64);
        for &byte in value {
            let byte = byte.min(0x7F);
            let bit = 1_u64 << (byte & 63);
            low |= if byte < 64 { bit } else { 0 };
            high |= if byte < 64 { 0 } else { bit };
        }
        Self(u128::from(high) << 64).union(Self(low.into()))
    }

    /// The bytes, or characters, from `start` to `end`, both included.
    pub(crate) fn range(start: u32, end: u32) -> Self {
        let above = 0x7F_u32.saturating_sub(end);
        Self(u128::MAX << start.min(0x7F) & u128::MAX >> above)
    }

    /// Whether the two sets share a byte.
    pub(crate) const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The bytes of either set.
    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The bytes in both sets.
    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The number of bytes in the set.
    pub(crate) const fn len(self) -> u32 {
        self.0.count_ones()
    }
}

/// The bytes of each value a transaction inspects, by the identity of the value (D55), as [`Folds`](super::Folds) keeps
/// the folded copies.
#[derive(Debug, Default)]
pub(crate) struct Present {
    /// Those of the values the state stored, at the place their id gives, which is cheaper than a hash: most reads are
    /// of these (D268). Empty for a value not read yet, or empty.
    stored: Vec<ByteSet>,
    /// Those of the values a chain made, and of the ids from [`STORED`].
    others: HashMap<FoldKey, ByteSet, BuildHasherDefault<IdHasher>>,
}

/// The ids [`Present::stored`] has a place for: 2 MiB of sets at most, however many values the rules write.
const STORED: usize = 65_536;

impl Present {
    /// The bytes of `value`, which `key` names: read the first time.
    pub(crate) fn of(&mut self, key: FoldKey, value: &[u8]) -> ByteSet {
        let place = usize::try_from(key.value.0)
            .ok()
            .filter(|&place| key.chain.is_none() && place < STORED);
        let Some(place) = place else {
            return *self.others.entry(key).or_insert_with(|| ByteSet::of(value));
        };
        if place >= self.stored.len() {
            // By 128, so that a small request allocates once.
            let len = place.saturating_add(1).next_multiple_of(128);
            self.stored.resize(len, ByteSet::default());
        }
        let Some(set) = self.stored.get_mut(place) else {
            return ByteSet::of(value);
        };
        if *set == ByteSet::default() {
            *set = ByteSet::of(value);
        }
        *set
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::ir::TransformationChainId;
    use crate::transform::ValueId;

    /// Each byte alone, at any place of a value, is in the set of the value and of no other byte's; a range has the
    /// bytes between its ends.
    #[test]
    fn a_set_holds_the_bytes_of_the_value() {
        let set = |byte: u8| ByteSet::of(&[byte]);
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let same = a.min(0x7F) == b.min(0x7F);
                assert_eq!(set(a).meets(set(b)), same, "{a} {b}");
                if let Some(between) = (a..=b).map(set).reduce(ByteSet::union) {
                    assert_eq!(ByteSet::range(a.into(), b.into()), between, "{a} {b}");
                }
            }
            assert_eq!(set(a).len(), 1);
            // One byte of each half, twice.
            for &twice in b"(x" {
                let (first, last) = (
                    ByteSet::of(&[a, twice, twice]),
                    ByteSet::of(&[twice, twice, a]),
                );
                assert_eq!(first, last);
                assert_eq!(first, set(a).union(set(twice)));
            }
        }
        assert_eq!(ByteSet::of(b""), ByteSet::default());
        assert!(!ByteSet::default().meets(ByteSet::default()));
    }

    /// A value is read once, whatever its id, and apart from what a chain made of it.
    #[test]
    fn each_key_keeps_the_bytes_first_read() {
        let mut present = Present::default();
        let ids = [0, 1, 127, 128, 300, 65_535, 65_536, u32::MAX];
        let keys = ids.into_iter().flat_map(|id| {
            [None, Some(0), Some(1)].map(|chain| FoldKey {
                chain: chain.map(TransformationChainId),
                value: ValueId(id),
            })
        });
        let named: Vec<_> = keys.zip(b'!'..).collect();
        for &(key, byte) in &named {
            assert_eq!(present.of(key, &[byte]), ByteSet::of(&[byte]), "{key:?}");
        }
        for (key, byte) in named {
            assert_eq!(present.of(key, b"~"), ByteSet::of(&[byte]), "{key:?}");
        }
        assert_eq!(present.stored.len(), STORED);
    }
}
