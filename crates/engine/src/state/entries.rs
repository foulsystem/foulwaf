//! The value store's building blocks: identities, stored values and ordered keyed lists.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::ops::Deref;
use std::rc::Rc;

use super::select::Text;
use crate::seclang::Variable;
use crate::transform::{ValueId, fold_key};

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

/// A key as it came in, and its lowercase form when lowercasing changes it.
///
/// The folded form is the only allocation a key costs, and D7 allows it: every lookup compares against a lowercased
/// selector, and folding once at insert is cheaper than folding on each of the rules that read the collection.
/// `MATCHED_VARS`, which rules almost never look up by key, folds on lookup instead
/// ([`Match`](super::matched::Match), D120).
///
/// A key that many entries repeat is [`Name::shared`]: they point at one copy of it and of its folded form, and so do
/// the matches of them ([`Key::Shared`](super::matched::Key), D143).
#[derive(Debug)]
pub(crate) enum Name<'a> {
    Own {
        name: Cow<'a, [u8]>,
        folded: Option<Box<[u8]>>,
    },
    Shared(Rc<SharedName>),
}

/// A key, with its lowercase form when lowercasing changes it, that any number of entries and matches point at.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SharedName {
    name: Box<[u8]>,
    folded: Option<Box<[u8]>>,
    /// `VARIABLE:name`, the name a match at this key shows, for the variable that first asked: one copy for every
    /// match at the key, as Coraza keeps one `matchedVarName` for the matches of a long key
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:645-652`, D143).
    joined: OnceCell<(Variable, Rc<SharedName>)>,
}

impl SharedName {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.name
    }

    /// The key as lookups compare it: lowercase.
    pub(crate) fn folded(&self) -> &[u8] {
        self.folded.as_deref().unwrap_or(&self.name)
    }

    /// `variable:name`, built on the first call and shared after it; `None` when another variable built it first, and
    /// the caller keeps its own.
    pub(crate) fn joined(&self, variable: Variable) -> Option<&Rc<SharedName>> {
        let (first, joined) = self.joined.get_or_init(|| {
            let joined = [variable.name().as_bytes(), b":", self.bytes()].concat();
            (variable, Name::shared(joined))
        });
        (*first == variable).then_some(joined)
    }
}

/// `name` lowercased, when lowercasing changes it.
fn folded_copy(name: &[u8]) -> Option<Box<[u8]>> {
    match fold_key(name) {
        Cow::Borrowed(_) => None,
        Cow::Owned(folded) => Some(folded.into_boxed_slice()),
    }
}

impl<'a> Name<'a> {
    fn own(name: Cow<'a, [u8]>) -> Self {
        let folded = folded_copy(&name);
        Self::Own { name, folded }
    }

    /// `name`, to be the key of any number of entries ([`Entries::push_shared`]).
    pub(crate) fn shared(name: Vec<u8>) -> Rc<SharedName> {
        let folded = folded_copy(&name);
        Rc::new(SharedName {
            name: name.into_boxed_slice(),
            folded,
            joined: OnceCell::new(),
        })
    }

    /// The key, borrowed from the request when it was.
    pub(crate) fn cow(&self) -> Cow<'a, [u8]> {
        match self {
            Self::Own { name, .. } => name.clone(),
            Self::Shared(shared) => Cow::Owned(shared.bytes().to_vec()),
        }
    }

    /// The key as lookups compare it: lowercase.
    pub(crate) fn folded(&self) -> &[u8] {
        match self {
            Self::Own { name, folded } => folded.as_deref().unwrap_or(name),
            Self::Shared(shared) => shared.folded(),
        }
    }

    /// The key as a value the collections store, to name a selection.
    pub(super) fn text(&self) -> Text<'_, 'a> {
        match self {
            Self::Own { name, .. } => Text::of(name),
            Self::Shared(shared) => Text::Shared(shared),
        }
    }
}

impl Deref for Name<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Own { name, .. } => name,
            Self::Shared(shared) => shared.bytes(),
        }
    }
}

/// One key and its value in a keyed collection (`ARGS_GET`, `REQUEST_HEADERS`, ...).
///
/// The key is kept as it came in: `ARGS_NAMES` and `MATCHED_VAR_NAME` show it that way, and `ARGS_COMBINED_SIZE`
/// counts its bytes (`coraza v3.9.0:internal/collections/map.go`, which stores `Key_` as given and matches on the
/// lowercased key). Lookups use [`Entry::folded`].
#[derive(Debug)]
pub(crate) struct Entry<'a> {
    pub(crate) name: Name<'a>,
    pub(crate) value: Cow<'a, [u8]>,
    pub(crate) value_id: ValueId,
    /// The identity of the key as a value, for the `*_NAMES` views.
    pub(crate) name_id: ValueId,
}

impl Entry<'_> {
    /// The key as lookups compare it: lowercase.
    pub(crate) fn folded(&self) -> &[u8] {
        self.name.folded()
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
        self.entries
            .push(Entry::new(Name::own(name), value, ids.next(), ids));
    }

    /// [`Self::push`] under a name other entries share (D143).
    pub(super) fn push_shared(
        &mut self,
        ids: &mut Ids,
        name: &Rc<SharedName>,
        value: Cow<'a, [u8]>,
    ) {
        let name = Name::Shared(Rc::clone(name));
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
            let alias = Name::own(Cow::Owned(alias));
            self.aliases
                .push(Entry::new(alias, value.clone(), value_id, ids));
        }
        self.entries
            .push(Entry::new(Name::own(name), value, value_id, ids));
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
    fn new(name: Name<'a>, value: Cow<'a, [u8]>, value_id: ValueId, ids: &mut Ids) -> Self {
        Self {
            name,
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
        assert!(
            all.get(1)
                .is_some_and(|e| matches!(e.name, Name::Own { folded: None, .. }))
        );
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
