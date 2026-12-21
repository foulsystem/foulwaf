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
//! The map starts with `TX:0` to `TX:10` empty, as `coraza 4e7f9751:internal/corazawaf/waf.go:282-286` makes them;
//! a snapshot key replaces the seed.
//!
//! # `setvar`
//!
//! [`Tx::add`] and [`Tx::subtract`] are `setvar:tx.k=+n` and `=-n`
//! (`coraza 4e7f9751:internal/actions/setvar.go:137-203`). The current value is `Atoi` of the first value of the key
//! (`strconv.Atoi`, the one [`crate::operator::atoi`] ports), missing or empty is 0, and a value that is not a number
//! leaves the variable as it is. Go's `+` wraps at `i64`; ours saturates (D7). Two cases of that file belong to the
//! evaluator, which sees the action's text: an operand that is not a number is stored as the literal text (unless it
//! starts with `tx.`), and an empty key is skipped.

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::entries::Ids;
use crate::compile::Snapshot;
use crate::operator::atoi;
use crate::transform::{Transformation, ValueId};

/// `setvar` found a value that is not a number, so it changed nothing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the value of the TX key is not a number")]
pub(crate) struct NotANumber;

/// The numbers `0` to `10` in decimal: the keys of the seeded captures, and most counts (`&ARGS`), written without
/// formatting a number each time.
const INDEX_KEYS: [&[u8]; 11] = [
    b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9", b"10",
];

/// `n` in decimal, borrowed from [`INDEX_KEYS`] up to 10.
pub(super) fn decimal(n: usize) -> Cow<'static, [u8]> {
    INDEX_KEYS.get(n).map_or_else(
        || Cow::Owned(n.to_string().into_bytes()),
        |text| Cow::Borrowed(*text),
    )
}

/// A key's value and the identity the transform cache keys it by. A write gives the key a new identity, so a cached
/// transformation of the old value is never read for the new one.
#[derive(Debug)]
struct Slot<'a> {
    value: Cow<'a, [u8]>,
    id: ValueId,
}

/// The `TX` collection of one transaction.
#[derive(Debug, Default)]
pub(crate) struct Tx<'a>(BTreeMap<Cow<'a, [u8]>, Slot<'a>>);

/// The key as the map holds it. The one allocation is a key with upper-case letters (D7).
fn folded(key: &[u8]) -> Cow<'_, [u8]> {
    Transformation::Lowercase.apply(key).value
}

impl<'a> Tx<'a> {
    pub(super) fn new(snapshot: &'a Snapshot, ids: &mut Ids) -> Self {
        let mut tx = Self::default();
        for key in INDEX_KEYS {
            tx.set_lasting(ids, key, Cow::Borrowed(b""));
        }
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
        self.0.get(&*folded(key)).map(|slot| &*slot.value)
    }

    /// The key `folded`, which is lowercase already, with its value and identity.
    pub(super) fn entry(&self, folded: &[u8]) -> Option<(&[u8], &[u8], ValueId)> {
        self.0
            .get_key_value(folded)
            .map(|(key, slot)| (&**key, &*slot.value, slot.id))
    }

    /// Every key, in byte order of the lowercase key, with its value and identity.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8], ValueId)> {
        self.0
            .iter()
            .map(|(key, slot)| (&**key, &*slot.value, slot.id))
    }

    pub(super) fn set(&mut self, ids: &mut Ids, key: &[u8], value: Cow<'a, [u8]>) {
        self.write(ids, key, value, |key| Cow::Owned(key.into_owned()));
    }

    /// [`Tx::set`] with a key that outlives the transaction, the program's: a new key that is lowercase already is
    /// borrowed, not copied.
    pub(super) fn set_lasting(&mut self, ids: &mut Ids, key: &'a [u8], value: Cow<'a, [u8]>) {
        self.write(ids, key, value, std::convert::identity);
    }

    /// Writes `value` under `key`; a new key goes into the map as `keep` makes it of the lowercase key.
    fn write<'k>(
        &mut self,
        ids: &mut Ids,
        key: &'k [u8],
        value: Cow<'a, [u8]>,
        keep: impl FnOnce(Cow<'k, [u8]>) -> Cow<'a, [u8]>,
    ) {
        let slot = Slot {
            value,
            id: ids.next(),
        };
        let key = folded(key);
        if let Some(old) = self.0.get_mut(&*key) {
            *old = slot;
        } else {
            self.0.insert(keep(key), slot);
        }
    }

    pub(super) fn remove(&mut self, key: &[u8]) {
        self.0.remove(&*folded(key));
    }

    /// `setvar:tx.key=+operand`.
    pub(super) fn add(
        &mut self,
        ids: &mut Ids,
        key: &[u8],
        operand: i64,
    ) -> Result<(), NotANumber> {
        self.adjust(ids, key, |current| current.saturating_add(operand))
    }

    /// `setvar:tx.key=-operand`.
    pub(super) fn subtract(
        &mut self,
        ids: &mut Ids,
        key: &[u8],
        operand: i64,
    ) -> Result<(), NotANumber> {
        self.adjust(ids, key, |current| current.saturating_sub(operand))
    }

    /// `setvar.go:163-188`: a missing or empty current value is 0, text `Atoi` refuses is an error and changes
    /// nothing; the result is written as its decimal bytes, the one allocation of the write.
    fn adjust(
        &mut self,
        ids: &mut Ids,
        key: &[u8],
        f: impl FnOnce(i64) -> i64,
    ) -> Result<(), NotANumber> {
        let current = match self.get(key) {
            None | Some([]) => 0,
            Some(text) => atoi(text).map_err(|_| NotANumber)?,
        };
        let result = f(current).to_string().into_bytes();
        self.set(ids, key, Cow::Owned(result));
        Ok(())
    }

    /// `CaptureField`: `TX:index` gets the capture (`coraza 4e7f9751:internal/corazawaf/transaction.go:465`). An
    /// index above 10 is ignored; `@rx` stops at 8 (D56), `@pm` at 9 (D61).
    pub(super) fn capture(&mut self, ids: &mut Ids, index: u8, value: Vec<u8>) {
        if let Some(key) = INDEX_KEYS.get(usize::from(index)) {
            self.set(ids, key, Cow::Owned(value));
        }
    }

    /// `resetCaptures`: `TX:0` to `TX:9` are empty again (`transaction.go:477-486`). Test-only, as in Coraza.
    #[cfg(test)]
    pub(super) fn reset_captures(&mut self, ids: &mut Ids) {
        for index in 0..=9_u8 {
            self.capture(ids, index, Vec::new());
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

    #[test]
    fn starts_from_the_snapshot_and_the_seeded_captures() {
        let snap = snapshot(&[("blocking_paranoia_level", "2"), ("5", "from setup")]);
        let tx = Tx::new(&snap, &mut Ids::default());
        assert_eq!(text(&tx, "blocking_paranoia_level"), Some("2".into()));
        // waf.go:282-286: TX:0..10 exist and are empty; the snapshot replaces a seed.
        assert_eq!(text(&tx, "0"), Some(String::new()));
        assert_eq!(text(&tx, "10"), Some(String::new()));
        assert_eq!(text(&tx, "11"), None);
        assert_eq!(text(&tx, "5"), Some("from setup".into()));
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

    /// `setvar.go:137-203`: `=+` on a numeric string (what a snapshot holds), on a missing key and on an empty one.
    #[test]
    fn add_on_a_numeric_string() {
        let snap = snapshot(&[("score", "5"), ("blank", "")]);
        let mut ids = Ids::default();
        let mut tx = Tx::new(&snap, &mut ids);
        assert_eq!(tx.add(&mut ids, b"score", 3), Ok(()));
        assert_eq!(text(&tx, "score"), Some("8".into()));
        assert_eq!(tx.add(&mut ids, b"blank", 2), Ok(()));
        assert_eq!(text(&tx, "blank"), Some("2".into()));
        assert_eq!(tx.add(&mut ids, b"missing", 4), Ok(()));
        assert_eq!(text(&tx, "missing"), Some("4".into()));
        assert_eq!(tx.subtract(&mut ids, b"score", 10), Ok(()));
        assert_eq!(text(&tx, "score"), Some("-2".into()));
    }

    #[test]
    fn go_atoi_grammar_decides_what_is_a_number() {
        let snap = snapshot(&[
            ("a", "+7"),
            ("b", "-7"),
            ("c", "7x"),
            ("d", " 7"),
            ("e", "99999999999999999999"),
        ]);
        let mut ids = Ids::default();
        let mut tx = Tx::new(&snap, &mut ids);
        assert_eq!(tx.add(&mut ids, b"a", 1), Ok(()));
        assert_eq!(tx.add(&mut ids, b"b", 1), Ok(()));
        assert_eq!(text(&tx, "a"), Some("8".into()));
        assert_eq!(text(&tx, "b"), Some("-6".into()));
        for key in [&b"c"[..], b"d", b"e"] {
            assert_eq!(tx.add(&mut ids, key, 1), Err(NotANumber));
        }
        // Unchanged.
        assert_eq!(text(&tx, "c"), Some("7x".into()));
    }

    #[test]
    fn arithmetic_saturates() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.set(
            &mut ids,
            b"n",
            Cow::Owned(i64::MAX.to_string().into_bytes()),
        );
        assert_eq!(tx.add(&mut ids, b"n", 1), Ok(()));
        assert_eq!(text(&tx, "n"), Some(i64::MAX.to_string()));
        tx.set(
            &mut ids,
            b"n",
            Cow::Owned(i64::MIN.to_string().into_bytes()),
        );
        assert_eq!(tx.subtract(&mut ids, b"n", 1), Ok(()));
        assert_eq!(text(&tx, "n"), Some(i64::MIN.to_string()));
    }

    #[test]
    fn a_write_gives_a_new_identity() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.set(&mut ids, b"k", Cow::Borrowed(b"1"));
        let before = tx.iter().map(|(_, _, id)| id).next();
        tx.set(&mut ids, b"k", Cow::Borrowed(b"1"));
        let after = tx.iter().map(|(_, _, id)| id).next();
        assert_ne!(before, after);
    }

    /// `transaction.go:465,477-486`.
    #[test]
    fn captures_set_and_reset_tx_0_to_9() {
        let mut ids = Ids::default();
        let mut tx = Tx::default();
        tx.capture(&mut ids, 0, b"whole".to_vec());
        tx.capture(&mut ids, 1, b"group".to_vec());
        tx.capture(&mut ids, 11, b"ignored".to_vec());
        assert_eq!(text(&tx, "1"), Some("group".into()));
        assert_eq!(text(&tx, "11"), None);
        tx.reset_captures(&mut ids);
        assert_eq!(text(&tx, "0"), Some(String::new()));
        assert_eq!(text(&tx, "9"), Some(String::new()));
        assert_eq!(text(&tx, "10"), None);
    }
}
