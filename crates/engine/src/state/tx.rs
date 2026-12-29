// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `TX` collection: a transaction's scratch variables.
//!
//! D7, D57: a key maps to bytes, as in Coraza, where every `TX` value is a string. A number is the bytes of its
//! decimal form, written when `setvar` computes it, so reading a counter never allocates. The map is a [`BTreeMap`]
//! keyed by the lowercase key: `TX` is case-insensitive, and the order of its iteration (a rule on `TX` selects every
//! key) must not depend on a hasher.
//!
//! # Starting state
//!
//! A transaction clones the setup snapshot (D54: [`Snapshot`], the `TX` that `SecAction`s of the configuration
//! prefix left) into a map whose keys and values borrow the snapshot's strings, so a clone costs one allocation per
//! key. A copy-on-write overlay (a shared base, a per-transaction map of what changed) would cost none until a write,
//! and would make every read two lookups; D51 asks for a profile first.
//!
//! The map holds no capture until a match writes one: `TX:0` to `TX:9` do not exist before (`6adf2817`, which took
//! the seeding of `TX:0` to `TX:10` out of `coraza v3.9.0:internal/corazawaf/waf.go`), so `&TX:1` is 0.
//!
//! # `setvar`
//!
//! [`Tx::change`] is `setvar:tx.k=+n` and `=-n` (`coraza v3.9.0:internal/actions/setvar.go:225-279`), the arithmetic
//! being [`relative_change`]'s. Whether a `setvar` is one is decided by its text, when the rule is parsed (D129); an
//! empty key is skipped by the evaluator.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::entries::Ids;
use crate::compile::Snapshot;
use crate::operator::relative_change;
use crate::transform::{ValueId, fold_key};

/// The numbers `0` to `10` in decimal: the keys of the captures (`TX:0` to `TX:9`), and most counts (`&ARGS`),
/// written without formatting a number each time.
const INDEX_KEYS: [&[u8]; 11] = [
    b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9", b"10",
];

/// How many captures `TX` holds: `TX:0` to `TX:9` (D129).
const CAPTURES: usize = 10;

/// `n` in decimal, borrowed from [`INDEX_KEYS`] up to 10.
pub(super) fn decimal(n: usize) -> Cow<'static, [u8]> {
    INDEX_KEYS.get(n).map_or_else(
        || Cow::Owned(n.to_string().into_bytes()),
        |text| Cow::Borrowed(*text),
    )
}

/// `text` as `TX` stores it: borrowed from [`INDEX_KEYS`] when it is one of them, as the scores and paranoia levels of
/// the CRS are, so that neither the write nor a match of the value allocates; copied otherwise.
pub(crate) fn stored(text: &[u8]) -> Cow<'static, [u8]> {
    INDEX_KEYS
        .into_iter()
        .find(|key| *key == text)
        .map_or_else(|| Cow::Owned(text.to_vec()), Cow::Borrowed)
}

/// A key's value and the identity the transform cache keys it by. A write gives the key a new identity, so a cached
/// transformation of the old value is never read for the new one.
#[derive(Debug)]
pub(super) struct Slot<'request> {
    pub(super) value: Cow<'request, [u8]>,
    pub(super) id: ValueId,
}

/// The `TX` collection of one transaction.
#[derive(Debug, Default)]
pub(crate) struct Tx<'request>(BTreeMap<Cow<'request, [u8]>, Slot<'request>>);

impl<'request> Tx<'request> {
    pub(super) fn new(snapshot: &'request Snapshot, ids: &mut Ids) -> Self {
        let mut tx = Self::default();
        for (key, value) in snapshot {
            tx.0.insert(
                Cow::Borrowed(key.as_bytes()),
                Slot {
                    value: Cow::Borrowed(value.as_bytes()),
                    id: ids.next(),
                },
            );
        }
        tx
    }

    /// The value of a key, ignoring the case of the key.
    pub(crate) fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.0.get(&*fold_key(key)).map(|slot| &*slot.value)
    }

    /// The key `folded`, which is lowercase already, with its value and identity.
    pub(super) fn entry(&self, folded: &[u8]) -> Option<(&Cow<'request, [u8]>, &Slot<'request>)> {
        self.0.get_key_value(folded)
    }

    /// Every key, in byte order of the lowercase key, with its value and identity.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&Cow<'request, [u8]>, &Slot<'request>)> {
        self.0.iter()
    }

    pub(super) fn set(&mut self, ids: &mut Ids, key: &[u8], value: Cow<'request, [u8]>) {
        self.write(ids, key, value, |key| Cow::Owned(key.into_owned()));
    }

    /// [`Tx::set`] with a key that outlives the transaction (the program's, or a static one): a new key that is lowercase already is
    /// borrowed, not copied.
    pub(super) fn set_lasting(
        &mut self,
        ids: &mut Ids,
        key: &'request [u8],
        value: Cow<'request, [u8]>,
    ) {
        self.write(ids, key, value, std::convert::identity);
    }

    /// Writes `value` under `key`; a new key goes into the map as `keep` makes it of the lowercase key.
    fn write<'key>(
        &mut self,
        ids: &mut Ids,
        key: &'key [u8],
        value: Cow<'request, [u8]>,
        keep: impl FnOnce(Cow<'key, [u8]>) -> Cow<'request, [u8]>,
    ) {
        let slot = Slot {
            value,
            id: ids.next(),
        };
        let key = fold_key(key);
        if let Some(old) = self.0.get_mut(&*key) {
            *old = slot;
        } else {
            self.0.insert(keep(key), slot);
        }
    }

    pub(super) fn remove(&mut self, key: &[u8]) {
        self.0.remove(&*fold_key(key));
    }

    /// `setvar:tx.key=+operand` or `=-operand`: [`relative_change`] of the current value, missing or empty being 0,
    /// written as its decimal bytes, which allocate above 10 or below 0; nothing when it gives nothing.
    pub(super) fn change(&mut self, ids: &mut Ids, key: &[u8], operand: &[u8], subtracts: bool) {
        let current = self.get(key).unwrap_or_default();
        if let Some(result) = relative_change(current, operand, subtracts) {
            let text = usize::try_from(result)
                .map_or_else(|_| Cow::Owned(result.to_string().into_bytes()), decimal);
            self.set(ids, key, text);
        }
    }

    /// `CaptureField`: `TX:index` gets the capture (`coraza v3.9.0:internal/corazawaf/transaction.go:536-547`). No
    /// operator writes above 9 (`@rx` stops there, D56); a higher index is ignored.
    pub(super) fn capture(&mut self, ids: &mut Ids, index: u8, value: Vec<u8>) {
        let key = INDEX_KEYS
            .get(..CAPTURES)
            .and_then(|keys| keys.get(usize::from(index)));
        if let Some(&key) = key {
            self.set_lasting(ids, key, Cow::Owned(value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(pairs: &[(&str, &str)]) -> Snapshot {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn text(tx: &Tx<'_>, key: &str) -> Option<String> {
        tx.get(key.as_bytes())
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    #[test]
    fn decimal_borrows_up_to_ten_and_formats_above() {
        assert_eq!(decimal(0), Cow::Borrowed(&b"0"[..]));
        assert!(matches!(decimal(10), Cow::Borrowed(b"10")));
        assert!(matches!(decimal(11), Cow::Owned(ref text) if text == b"11"));
        assert_eq!(&*decimal(1234), b"1234");
    }

    /// The text of a number up to 10 is borrowed, any other copied: an empty text and the start of a number are not
    /// one.
    #[test]
    fn stored_borrows_only_the_text_of_a_small_number() {
        assert!(matches!(stored(b"7"), Cow::Borrowed(b"7")));
        assert!(matches!(stored(b"10"), Cow::Borrowed(b"10")));
        for text in [&b""[..], b"11", b"1x", b"01"] {
            assert!(matches!(stored(text), Cow::Owned(ref bytes) if bytes == text));
        }
    }

    #[test]
    fn starts_from_the_snapshot_without_captures() {
        let snap = snapshot(&[("blocking_paranoia_level", "2"), ("5", "from setup")]);
        let tx = Tx::new(&snap, &mut Ids::default());
        assert_eq!(text(&tx, "blocking_paranoia_level"), Some("2".into()));
        // 6adf2817: no TX:0..10 before a capture.
        assert_eq!(text(&tx, "0"), None);
        assert_eq!(text(&tx, "5"), Some("from setup".into()));
        assert_eq!(tx.iter().count(), 2);
    }

    #[test]
    fn keys_ignore_case() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.set(&mut ids, b"Anomaly_Score", Cow::Borrowed(b"5"));
        assert_eq!(text(&tx, "anomaly_score"), Some("5".into()));
        assert_eq!(text(&tx, "ANOMALY_SCORE"), Some("5".into()));
        tx.remove(b"AnOmAlY_sCoRe");
        assert_eq!(text(&tx, "anomaly_score"), None);
    }

    /// `setvar.go:225-279`: `=+` and `=-` on a numeric string (what a snapshot holds), on a missing key, on an empty
    /// one and on text; an operand naming a `tx.` variable changes nothing.
    #[test]
    fn change_on_a_numeric_string() {
        let snap = snapshot(&[("score", "5"), ("blank", ""), ("word", "7x")]);
        let mut ids = Ids::default();
        let mut tx = Tx::new(&snap, &mut ids);
        tx.change(&mut ids, b"SCORE", b"3", false);
        assert_eq!(text(&tx, "score"), Some("8".into()));
        tx.change(&mut ids, b"blank", b"2", false);
        assert_eq!(text(&tx, "blank"), Some("2".into()));
        tx.change(&mut ids, b"missing", b"4", false);
        assert_eq!(text(&tx, "missing"), Some("4".into()));
        tx.change(&mut ids, b"score", b"10", true);
        assert_eq!(text(&tx, "score"), Some("-2".into()));
        tx.change(&mut ids, b"word", b"1", false);
        assert_eq!(text(&tx, "word"), Some("1".into()));
        tx.change(&mut ids, b"word", b"tx.a", false);
        assert_eq!(text(&tx, "word"), Some("1".into()));
    }

    #[test]
    fn a_write_gives_a_new_identity() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.set(&mut ids, b"k", Cow::Borrowed(b"1"));
        let before = tx.iter().map(|(_, slot)| slot.id).next();
        tx.set(&mut ids, b"k", Cow::Borrowed(b"1"));
        let after = tx.iter().map(|(_, slot)| slot.id).next();
        assert_ne!(before, after);
    }

    /// `transaction.go:536-547`.
    #[test]
    fn captures_set_tx_0_to_9() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.capture(&mut ids, 0, b"whole".to_vec());
        tx.capture(&mut ids, 9, b"ninth".to_vec());
        tx.capture(&mut ids, 10, b"ignored".to_vec());
        assert_eq!(text(&tx, "0"), Some("whole".into()));
        assert_eq!(text(&tx, "9"), Some("ninth".into()));
        assert_eq!(text(&tx, "10"), None);
        assert_eq!(tx.iter().count(), 2);
    }
}
