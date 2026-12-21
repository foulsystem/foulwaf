//! The value store's building blocks: identities, stored values and ordered keyed lists.

use std::borrow::Cow;

use crate::transform::{Transformation, ValueId};

/// Hands out [`ValueId`]s: a new one for every value the transaction stores, so that the transform cache never
/// confuses two values (D51).
///
/// An id is a `u32` that stops at its maximum instead of wrapping. A transaction stores at most two ids per byte of
/// the request, plus one per `setvar` a rule runs, so it does not get there; if it did, ids would repeat and the
/// cache could return the transform of another value. That is a bound, not a case the engine handles.
#[derive(Debug, Default)]
pub(super) struct Ids(u32);

impl Ids {
    pub(super) fn next(&mut self) -> ValueId {
        let id = ValueId(self.0);
        self.0 = self.0.saturating_add(1);
        id
    }
}

/// A value the transaction stores, with its identity.
#[derive(Debug)]
pub(crate) struct Stored<'a> {
    pub(crate) value: Cow<'a, [u8]>,
    pub(crate) id: ValueId,
}

/// One key and its value in a keyed collection (`ARGS_GET`, `REQUEST_HEADERS`, ...).
///
/// The key is kept as it came in: `ARGS_NAMES` and `MATCHED_VAR_NAME` show it that way, and `ARGS_COMBINED_SIZE`
/// counts its bytes (`coraza 4e7f9751:internal/collections/map.go`, which stores `Key_` as given and matches on the
/// lowercased key). Lookups use [`Entry::folded`].
#[derive(Debug)]
pub(crate) struct Entry<'a> {
    pub(crate) name: Cow<'a, [u8]>,
    /// The lowercased key, when lowercasing changed it. This is the only allocation a key costs, and D7 allows it:
    /// every lookup compares against a lowercased selector, and folding once at insert is cheaper than folding on
    /// each of the rules that read the collection. `MATCHED_VARS`, which rules almost never look up by key, folds on
    /// lookup instead ([`Match`](super::matched::Match), D120).
    folded: Option<Box<[u8]>>,
    pub(crate) value: Cow<'a, [u8]>,
    pub(crate) value_id: ValueId,
    /// The identity of the key as a value, for the `*_NAMES` views.
    pub(crate) name_id: ValueId,
}

impl Entry<'_> {
    /// The key as lookups compare it: lowercase.
    pub(crate) fn folded(&self) -> &[u8] {
        self.folded.as_deref().unwrap_or(&self.name)
    }
}

/// An ordered list of keyed values. Duplicate keys stay, in insertion order (D7); lookups are linear scans, because
/// a request has few values and a hash map would cost an allocation per collection.
///
/// An argument list also holds aliases: the entries again under the name PHP gives them, where it differs (D124).
/// They are apart from the entries, as Coraza keeps them (`coraza v3.9.0:internal/collections/map.go:31-33`): a
/// lookup by key and a name listing see them, [`Entries::iter`], [`Entries::len`] and so the sizes and the limits do
/// not.
#[derive(Debug, Default)]
pub(crate) struct Entries<'a> {
    entries: Vec<Entry<'a>>,
    aliases: Vec<Entry<'a>>,
}

impl<'a> Entries<'a> {
    pub(super) fn push(&mut self, ids: &mut Ids, name: Cow<'a, [u8]>, value: Cow<'a, [u8]>) {
        self.entries.push(Entry::new(name, value, ids.next(), ids));
    }

    /// [`Self::push`] for an argument, which PHP may file under another name: `Add` then `addPHPAlias`
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:920-950`). The alias is the same value, with the same
    /// identity, so the transform cache serves both (D51). It costs nothing to a name PHP keeps; for one it renames, it
    /// copies the name, and the value when the value is itself a copy.
    pub(super) fn push_argument(
        &mut self,
        ids: &mut Ids,
        name: Cow<'a, [u8]>,
        value: Cow<'a, [u8]>,
    ) {
        let value_id = ids.next();
        if let Some(alias) = super::target::php_name(&name) {
            self.aliases
                .push(Entry::new(Cow::Owned(alias), value.clone(), value_id, ids));
        }
        self.entries.push(Entry::new(name, value, value_id, ids));
    }

    /// The entries, without the aliases.
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, Entry<'a>> {
        self.entries.iter()
    }

    /// The entries, then the aliases when `aliases` is set: what `FindAll`, or a lookup by key, walks.
    pub(crate) fn iter_with(
        &self,
        aliases: bool,
    ) -> std::iter::Chain<std::slice::Iter<'_, Entry<'a>>, std::slice::Iter<'_, Entry<'a>>> {
        let aliases = if aliases {
            self.aliases.as_slice()
        } else {
            &[]
        };
        self.entries.iter().chain(aliases)
    }

    /// The number of entries, without the aliases.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<'a> Entry<'a> {
    fn new(name: Cow<'a, [u8]>, value: Cow<'a, [u8]>, value_id: ValueId, ids: &mut Ids) -> Self {
        let lowered = Transformation::Lowercase.apply(&name);
        let folded = lowered
            .changed
            .then(|| lowered.value.into_owned().into_boxed_slice());
        Self {
            name,
            folded,
            value,
            value_id,
            name_id: ids.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_folded_once_and_kept_as_given() {
        let mut ids = Ids::default();
        let mut entries = Entries::default();
        entries.push(&mut ids, Cow::Borrowed(b"Foo"), Cow::Borrowed(b"1"));
        entries.push(&mut ids, Cow::Borrowed(b"bar"), Cow::Borrowed(b"2"));
        let all: Vec<_> = entries.iter().collect();
        assert_eq!(all.len(), 2);
        assert_eq!(
            all.first().map(|e| (&*e.name, e.folded())),
            Some((&b"Foo"[..], &b"foo"[..]))
        );
        // Already lowercase: no copy.
        assert!(all.get(1).is_some_and(|e| e.folded.is_none()));
    }

    #[test]
    fn every_stored_value_has_its_own_id() {
        let mut ids = Ids::default();
        let mut entries = Entries::default();
        entries.push(&mut ids, Cow::Borrowed(b"a"), Cow::Borrowed(b"x"));
        entries.push(&mut ids, Cow::Borrowed(b"a"), Cow::Borrowed(b"x"));
        let mut seen: Vec<ValueId> = entries
            .iter()
            .flat_map(|e| [e.value_id, e.name_id])
            .collect();
        seen.sort_by_key(|id| id.0);
        seen.dedup();
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn ids_stop_at_the_maximum() {
        let mut ids = Ids(u32::MAX);
        assert_eq!(ids.next(), ValueId(u32::MAX));
        assert_eq!(ids.next(), ValueId(u32::MAX));
    }
}
