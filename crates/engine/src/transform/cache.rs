//! The per-transaction cache of transformed values (D10).
//!
//! The CRS applies the same `t:` chain to the same value in many rules; the cache keeps the first result so that
//! each (chain, value) pair is transformed once per transaction. It is lazy: a pair is stored when a rule first asks
//! for it. A rule with `t:none` has an empty chain and does not go through the cache.
//!
//! The chain is a [`TransformationChainId`]. The value is a [`ValueId`]: the transaction state
//! (`crate::state`) gives every value it stores a new one, and a write to `TX` a new one for the key.
//!
//! # Two steps, so a rule can hold several values
//!
//! A rule with several targets (`ARGS|REQUEST_HEADERS`) transforms each value and then matches them all. A
//! single `get_or_transform(&mut self, ..) -> &[u8]` would keep the cache mutably borrowed for as long as its result
//! lives, so only one transformed value could be held at a time. Instead [`TransformCache::ensure`] takes `&mut self`
//! and returns a [`CacheIdx`], which borrows nothing, and [`TransformCache::changed`] takes `&self`: any number of
//! results can be alive at once, and read in any order. The store only grows, so an index stays valid until the
//! cache is dropped.

use std::borrow::Cow;
use std::collections::HashMap;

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
    Stored(usize),
}

/// Where [`TransformCache::ensure`] left a result, for [`TransformCache::changed`]. It belongs to the cache that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CacheIdx(Entry);

/// One transaction's transformed values. Dropped with the transaction.
#[derive(Debug)]
pub(crate) struct TransformCache {
    entries: HashMap<(TransformationChainId, ValueId), Entry>,
    /// The results that differ from their input, in the order they were made. A `Vec<u8>` keeps the spare capacity
    /// its transform left (a `Rewriter` result up to twice its length, `base64_decode` its input's) for the
    /// transaction: the bytes allocated fall, but the peak of one transaction can rise, which gungraun's total does
    /// not show.
    stored: Vec<Vec<u8>>,
}

/// The (chain, value) pairs the cache holds before its map grows: the most a table of 128 buckets takes, 7/8 of them.
/// In gungraun's benchmarks (D112) a CRS request reaches 33 pairs clean at PL1, 47 at PL4, 86 for the attack at PL1
/// and 117 at PL4: all but the last fit, in one allocation where growing from empty took five or six (D120).
const PAIRS: usize = 112;

/// The results the cache stores before its store grows. In gungraun's benchmarks (D112) a CRS request stores 8 clean
/// at PL1, 11 at PL4, 18 for the attack at PL1 and 22 at PL4: all fit, in one allocation where growing from empty
/// took two to four (D133).
const RESULTS: usize = 24;

impl Default for TransformCache {
    fn default() -> Self {
        Self {
            entries: HashMap::with_capacity(PAIRS),
            stored: Vec::with_capacity(RESULTS),
        }
    }
}

impl TransformCache {
    /// Makes sure the cache holds what `transform` makes of `input`, which is the value `value`, for the chain
    /// `chain`: it calls `transform` when the pair is not there yet, and keeps what it returns.
    ///
    /// `transform` must give the same answer for the same pair; the cache does not check.
    pub(crate) fn ensure(
        &mut self,
        chain: TransformationChainId,
        value: ValueId,
        input: &[u8],
        transform: impl FnOnce(&[u8]) -> Cow<'_, [u8]>,
    ) -> CacheIdx {
        if let Some(&entry) = self.entries.get(&(chain, value)) {
            return CacheIdx(entry);
        }
        let entry = match transform(input) {
            // The same bytes, not equal ones: a borrowed prefix of the input is a different value.
            Cow::Borrowed(bytes) if std::ptr::eq(bytes, input) => Entry::Same,
            changed => {
                let position = self.stored.len();
                self.stored.push(changed.into_owned());
                Entry::Stored(position)
            }
        };
        self.entries.insert((chain, value), entry);
        CacheIdx(entry)
    }

    /// The bytes the chain made of the value `idx` stands for, or `None` when it left the value alone: the input is
    /// the result then, and the caller keeps it as it holds it, a borrow of the request included (D120).
    pub(crate) fn changed(&self, idx: CacheIdx) -> Option<&[u8]> {
        match idx.0 {
            Entry::Same => None,
            Entry::Stored(position) => {
                Some(self.stored.get(position).map_or_default(Vec::as_slice))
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

    fn run(bytes: &[u8]) -> Cow<'_, [u8]> {
        apply_chain(&CHAIN, bytes)
    }

    #[test]
    fn a_cache_starts_with_room_for_a_requests_pairs() {
        assert!(TransformCache::default().entries.capacity() >= PAIRS);
    }

    #[test]
    fn a_cache_starts_with_room_for_a_requests_results() {
        assert!(TransformCache::default().stored.capacity() >= RESULTS);
    }

    #[test]
    fn the_same_chain_on_the_same_value_transforms_once() {
        let calls = Cell::new(0_u32);
        let mut cache = TransformCache::default();
        let input = b"%41BC";
        for _ in 0..3 {
            let idx = cache.ensure(TransformationChainId(0), ValueId(0), input, |bytes| {
                calls.set(calls.get() + 1);
                apply_chain(&CHAIN, bytes)
            });
            assert_eq!(cache.changed(idx), Some(&b"abc"[..]));
        }
        assert_eq!(calls.get(), 1);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn another_chain_or_another_value_transforms_again() {
        let calls = Cell::new(0_u32);
        let mut cache = TransformCache::default();
        let mut ask = |chain: usize, value: u32, input: &'static [u8]| {
            let idx = cache.ensure(
                TransformationChainId(chain),
                ValueId(value),
                input,
                |bytes| {
                    calls.set(calls.get() + 1);
                    apply_chain(&CHAIN, bytes)
                },
            );
            cache.changed(idx).unwrap_or(input).to_vec()
        };
        assert_eq!(ask(0, 0, b"%41"), b"a");
        assert_eq!(ask(1, 0, b"%41"), b"a");
        assert_eq!(ask(0, 1, b"%42"), b"b");
        assert_eq!(ask(0, 0, b"%41"), b"a");
        assert_eq!(calls.get(), 3);
    }

    /// The regression test of the borrow trap: a rule with several targets holds every transformed value at once.
    #[test]
    fn several_results_can_be_held_at_once() {
        let mut cache = TransformCache::default();
        let (first, second, third): (&[u8], &[u8], &[u8]) = (b"%41", b"%42", b"abc");
        let chain = TransformationChainId(0);
        let a = cache.ensure(chain, ValueId(0), first, run);
        let b = cache.ensure(chain, ValueId(1), second, run);
        let c = cache.ensure(chain, ValueId(2), third, run);
        let held = [cache.changed(a), cache.changed(b), cache.changed(c)];
        assert_eq!(held, [Some(b"a".as_slice()), Some(b"b"), None]);
    }

    #[test]
    fn a_value_the_chain_leaves_alone_is_not_stored_twice() {
        let mut cache = TransformCache::default();
        let input = b"abc";
        let idx = cache.ensure(TransformationChainId(0), ValueId(0), input, |bytes| {
            apply_chain(&CHAIN, bytes)
        });
        assert_eq!(idx, CacheIdx(Entry::Same));
        assert_eq!(cache.changed(idx), None);
        assert_eq!(cache.stored.len(), 0);
    }

    #[test]
    fn a_borrowed_prefix_is_a_changed_value() {
        let mut cache = TransformCache::default();
        let input = b"abc  ";
        let idx = cache.ensure(TransformationChainId(0), ValueId(0), input, |bytes| {
            Cow::Borrowed(bytes.get(..3).unwrap_or_default())
        });
        assert_eq!(idx, CacheIdx(Entry::Stored(0)));
        assert_eq!(cache.changed(idx), Some(&b"abc"[..]));
    }

    #[test]
    fn an_empty_chain_is_the_input() {
        // `t:none`: nothing to cache, the caller uses the value as it is.
        let out = apply_chain(&[], b"%41");
        assert!(matches!(out, Cow::Borrowed(b"%41")));
    }
}
