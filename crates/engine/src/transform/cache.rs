// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The per-transaction cache of transformed values (D10).
//!
//! The CRS applies the same `t:` chain to the same value in many rules; the cache keeps the first result so that
//! each (chain, value) pair is transformed once per transaction. It is lazy: a pair is stored when a rule first asks
//! for it. A chain that cannot change the value, `t:none` included, does not go through the cache (D268).
//!
//! The chain is a [`TransformationChainId`]. The value is a [`ValueId`]: the transaction state
//! (`crate::state`) gives every value it stores a new one, and a write to `TX` a new one for the key.
//!
//! A result borrows the cache, so a rule reads one at a time: a match copies what it keeps before the next value.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::compile::ir::TransformationChainId;

/// Names one value of the transaction (a variable's value, as the transaction stores it): the state hands
/// out a new one for every value it stores, so two values never share one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ValueId(pub(crate) u32);

/// What a chain made of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    /// The chain left the bytes as they are: the input is the answer, and nothing is stored twice (D7).
    Same,
    /// The chain changed the bytes: the position of the result in the store.
    Stored(u32),
}

/// Hashes the two ids of a pair, here and in `operator/fold.rs` and `operator/present.rs`. The engine counts them up, so a
/// request cannot choose ones that collide, and the keyed hash of the standard library would protect nothing.
#[derive(Debug, Default)]
pub(crate) struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u32(u32::from(byte));
        }
    }

    fn write_u32(&mut self, id: u32) {
        // An odd multiplier with its bits spread (2^64 divided by the golden ratio): the map reads the hash's low bits
        // and its top seven.
        self.0 = (self.0.rotate_left(5) ^ u64::from(id)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }

    fn write_usize(&mut self, id: usize) {
        self.write_u32(u32::try_from(id).unwrap_or(u32::MAX));
    }
}

/// One transaction's transformed values. Dropped with the transaction.
#[derive(Debug)]
pub(crate) struct TransformCache {
    entries: HashMap<(TransformationChainId, ValueId), Entry, BuildHasherDefault<IdHasher>>,
    /// The results that differ from their input, in the order they were made. A `Vec<u8>` keeps the spare capacity
    /// its transform left (a `Rewriter` result up to twice its length, `base64_decode` its input's) for the
    /// transaction: the bytes allocated fall, but the peak of one transaction can rise, which gungraun's total does
    /// not show.
    stored: Vec<Vec<u8>>,
}

/// The (chain, value) pairs the cache holds before its map grows: the most a table of 64 buckets takes, 7/8 of them.
/// In gungraun's benchmarks (D112) a CRS request reaches 10 pairs clean at PL1, 15 at PL4, 23 for the attack at PL1
/// and 31 at PL4 (D268): all fit, in one allocation where growing from empty takes several (D120).
const PAIRS: usize = 56;

/// The results the cache stores before its store grows. In gungraun's benchmarks (D112) a CRS request stores 8 clean
/// at PL1, 11 at PL4, 18 for the attack at PL1 and 22 at PL4: all fit, in one allocation where growing from empty
/// took two to four (D133).
const RESULTS: usize = 24;

impl Default for TransformCache {
    fn default() -> Self {
        Self {
            entries: HashMap::with_capacity_and_hasher(PAIRS, BuildHasherDefault::default()),
            stored: Vec::with_capacity(RESULTS),
        }
    }
}

impl TransformCache {
    /// The bytes the chain `chain` makes of `input`, which is the value `value`, or `None` when it leaves the value
    /// alone: the input is the result then, and the caller keeps it as it holds it, a borrow of the request included
    /// (D120). It calls `transform` when no rule asked for the pair yet, and keeps what it returns.
    ///
    /// `transform` must give the same answer for the same pair; the cache does not check.
    pub(crate) fn changed(
        &mut self,
        chain: TransformationChainId,
        value: ValueId,
        input: &[u8],
        transform: impl FnOnce(&[u8]) -> Cow<'_, [u8]>,
    ) -> Option<&[u8]> {
        let stored = &mut self.stored;
        let entry = self
            .entries
            .entry((chain, value))
            .or_insert_with(|| match transform(input) {
                // The same bytes, not equal ones: a borrowed prefix of the input is a different value.
                Cow::Borrowed(bytes) if std::ptr::eq(bytes, input) => Entry::Same,
                changed => {
                    let position = u32::try_from(stored.len()).unwrap_or(u32::MAX);
                    stored.push(changed.into_owned());
                    Entry::Stored(position)
                }
            });
        match *entry {
            Entry::Same => None,
            Entry::Stored(position) => {
                let position = usize::try_from(position).ok()?;
                self.stored.get(position).map(Vec::as_slice)
            }
        }
    }

    /// The number of (chain, value) pairs held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::transform::{Transformation, apply_chain};

    const CHAIN: [Transformation; 2] = [Transformation::UrlDecodeUni, Transformation::Lowercase];

    #[test]
    fn a_cache_starts_with_room_for_a_requests_pairs() {
        assert!(TransformCache::default().entries.capacity() >= PAIRS);
    }

    #[test]
    fn a_cache_starts_with_room_for_a_requests_results() {
        assert!(TransformCache::default().stored.capacity() >= RESULTS);
    }

    /// A row of the map is 16 bytes (D211): a wider id or position doubles the table.
    #[test]
    fn a_row_of_the_map_is_16_bytes() {
        assert_eq!(
            std::mem::size_of::<((TransformationChainId, ValueId), Entry)>(),
            16
        );
    }

    #[test]
    fn the_same_chain_on_the_same_value_transforms_once() {
        let calls = Cell::new(0_u32);
        let mut cache = TransformCache::default();
        let input = b"%41BC";
        for _ in 0..3 {
            let changed = cache.changed(TransformationChainId(0), ValueId(0), input, |bytes| {
                calls.set(calls.get() + 1);
                apply_chain(&CHAIN, bytes)
            });
            assert_eq!(changed, Some(&b"abc"[..]));
        }
        assert_eq!(calls.get(), 1);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn another_chain_or_another_value_transforms_again() {
        let calls = Cell::new(0_u32);
        let mut cache = TransformCache::default();
        let mut ask = |chain: u32, value: u32, input: &'static [u8]| {
            let changed = cache.changed(
                TransformationChainId(chain),
                ValueId(value),
                input,
                |bytes| {
                    calls.set(calls.get() + 1);
                    apply_chain(&CHAIN, bytes)
                },
            );
            changed.unwrap_or(input).to_vec()
        };
        assert_eq!(ask(0, 0, b"%41"), b"a");
        assert_eq!(ask(1, 0, b"%41"), b"a");
        assert_eq!(ask(0, 1, b"%42"), b"b");
        assert_eq!(ask(0, 0, b"%41"), b"a");
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn a_value_the_chain_leaves_alone_is_not_stored_twice() {
        let mut cache = TransformCache::default();
        let input = b"abc";
        let changed = cache.changed(TransformationChainId(0), ValueId(0), input, |bytes| {
            apply_chain(&CHAIN, bytes)
        });
        assert_eq!(changed, None);
        assert_eq!(cache.stored.len(), 0);
    }

    #[test]
    fn a_borrowed_prefix_is_a_changed_value() {
        let mut cache = TransformCache::default();
        let input = b"abc  ";
        let changed = cache.changed(TransformationChainId(0), ValueId(0), input, |bytes| {
            Cow::Borrowed(bytes.get(..3).unwrap_or_default())
        });
        assert_eq!(changed, Some(&b"abc"[..]));
    }

    /// The map reads a hash's low bits as the bucket and its top seven as the tag (D211). Counted ids, which are all a
    /// request can make, must fill both as evenly as random ones would: at this load, random ids put 5 or more in
    /// about 60 of the buckets, and these put at most 2 in any.
    #[test]
    fn counted_ids_spread_over_the_buckets_and_the_tags() {
        use std::hash::Hash;
        let buckets = 1_usize << 17;
        for (chains, values) in [(40_u32, 2_000_u32), (1, 80_000), (400, 200)] {
            let mut load = vec![0_u8; buckets];
            let mut tags = [0_u32; 128];
            for (chain, value) in (0..chains).flat_map(|c| (0..values).map(move |v| (c, v))) {
                let mut hasher = IdHasher::default();
                (TransformationChainId(chain), ValueId(value)).hash(&mut hasher);
                let hash = hasher.finish();
                load[usize::try_from(hash).unwrap() & (buckets - 1)] += 1;
                tags[usize::try_from(hash >> 57).unwrap()] += 1;
            }
            assert!(load.iter().all(|&n| n <= 2), "{chains}x{values}");
            let mean = chains * values / 128;
            assert!(
                tags.iter().all(|&n| n > mean / 2 && n < mean * 3 / 2),
                "{chains}x{values}"
            );
        }
    }

    /// A pair's ids go in as `u32`, the `Option` tag of a fold key as a `usize`, and a byte slice as bytes: each moves
    /// the hash, and in an order that shows.
    #[test]
    fn every_kind_of_write_moves_the_hash() {
        let hash = |write: fn(&mut IdHasher)| {
            let mut hasher = IdHasher::default();
            write(&mut hasher);
            hasher.finish()
        };
        let start = hash(|_| {});
        assert_ne!(hash(|h| h.write_usize(1)), start);
        assert_ne!(hash(|h| h.write_usize(1)), hash(|h| h.write_usize(2)));
        assert_ne!(hash(|h| h.write(&[1, 2])), start);
        assert_ne!(hash(|h| h.write(&[1, 2])), hash(|h| h.write(&[2, 1])));
    }

    #[test]
    fn an_empty_chain_is_the_input() {
        // `t:none`: nothing to cache, the caller uses the value as it is.
        let out = apply_chain(&[], b"%41");
        assert!(matches!(out, Cow::Borrowed(b"%41")));
    }
}
