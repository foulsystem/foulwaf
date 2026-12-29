// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The value store's building blocks: identities, stored values and ordered keyed lists.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;

use super::select::Text;
use crate::seclang::Variable;
use crate::transform::{ValueId, fold_key};

/// Hands out [`ValueId`]s: a new one for every value the transaction stores, so that the transform cache never
/// confuses two values (D51).
///
/// An id is a `u32` that stops at its maximum instead of wrapping. A transaction hands out ids in proportion to the
/// bytes of the request (one per stored value, `TX` write and capture, two per match), so it does not get there; if it did, ids would repeat and the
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
pub(crate) struct Stored<'request> {
    pub(crate) value: Cow<'request, [u8]>,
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
/// the matches of them ([`Key::Shared`](super::matched::Key), D143). The entries of a multipart part repeat its form
/// name so, in every collection the part fills (D233).
#[derive(Debug)]
pub(crate) enum Name<'request> {
    Own {
        name: Cow<'request, [u8]>,
        folded: Option<Box<[u8]>>,
    },
    Shared(Rc<SharedName>),
}

/// A key, with its lowercase form when lowercasing changes it, that any number of entries and matches point at.
///
/// Two of them are equal when their keys are, whatever each has built since.
#[derive(Debug)]
pub(crate) struct SharedName {
    name: Box<[u8]>,
    folded: Option<Box<[u8]>>,
    /// `VARIABLE:name`, the name a match at this key shows, for each variable that asked: one copy for every match of
    /// the variable at the key, as Coraza keeps one `matchedVarName` for the matches of a long key
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:645-652`, D143).
    joined: OnceCell<Joined>,
    /// The key as the verdict keeps it, for the matches of a logged rule at this key: one copy for every match of every
    /// rule and variable (D236). Built by the first of them, so a request that logs no match at the key pays nothing.
    kept: OnceCell<Arc<[u8]>>,
    /// The name PHP files an argument sent under this one under, when it is another one (D124): one copy for every
    /// alias of the entries at the key (D233). It depends on the key alone, so whoever asks first builds it for all.
    alias: OnceCell<Option<Rc<SharedName>>>,
}

/// The name a match of `variable` at a key shows, and after it those of the variables that asked later.
///
/// The entries of a multipart part sit under one key in several collections (D233), so several variables ask: the
/// list is as long as the variables whose matches at the key had their name read, and the first of them, which is the
/// only one for a key in one collection, costs no allocation besides its name.
#[derive(Debug)]
struct Joined {
    variable: Variable,
    name: Rc<SharedName>,
    next: OnceCell<Box<Joined>>,
}

impl PartialEq for SharedName {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for SharedName {}

impl SharedName {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.name
    }

    /// The key as lookups compare it: lowercase.
    pub(crate) fn folded(&self) -> &[u8] {
        self.folded.as_deref().unwrap_or(&self.name)
    }

    /// The key for a verdict whose matches keep it: a copy, built on the first call and shared after it (D236).
    pub(crate) fn kept(&self) -> &Arc<[u8]> {
        self.kept.get_or_init(|| Arc::from(&*self.name))
    }

    /// `variable:name`, built on the first call for `variable` and shared after it.
    pub(crate) fn joined(&self, variable: Variable) -> &Rc<SharedName> {
        let join = || Joined {
            variable,
            name: Name::shared([variable.name().as_bytes(), b":", self.bytes()].concat()),
            next: OnceCell::new(),
        };
        let mut joined = self.joined.get_or_init(join);
        loop {
            if joined.variable == variable {
                return &joined.name;
            }
            match joined.next.get() {
                Some(next) => joined = next,
                None => return &joined.next.get_or_init(|| Box::new(join())).name,
            }
        }
    }

    /// The variables that have asked for a `VARIABLE:name`, in the order they asked.
    #[cfg(test)]
    pub(crate) fn joined_variables(&self) -> Vec<Variable> {
        let mut asked = Vec::new();
        let mut next = self.joined.get();
        while let Some(joined) = next {
            asked.push(joined.variable);
            next = joined.next.get().map(|next| &**next);
        }
        asked
    }

    /// The PHP name of the key ([`php_name`](super::target::php_name)), built on the first call and shared after it;
    /// `None` for a name PHP keeps or drops.
    fn alias(&self) -> Option<&Rc<SharedName>> {
        self.alias
            .get_or_init(|| super::target::php_name(&self.name).map(Name::shared))
            .as_ref()
    }
}

/// `name` lowercased, when lowercasing changes it.
fn folded_copy(name: &[u8]) -> Option<Box<[u8]>> {
    match fold_key(name) {
        Cow::Borrowed(_) => None,
        Cow::Owned(folded) => Some(folded.into_boxed_slice()),
    }
}

impl<'request> Name<'request> {
    fn own(name: Cow<'request, [u8]>) -> Self {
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
            kept: OnceCell::new(),
            alias: OnceCell::new(),
        })
    }

    /// The key, borrowed from the request when it was.
    pub(crate) fn cow(&self) -> Cow<'request, [u8]> {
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
    pub(super) fn text(&self) -> Text<'_, 'request> {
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
pub(crate) struct Entry<'request> {
    pub(crate) name: Name<'request>,
    pub(crate) value: Cow<'request, [u8]>,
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

/// An ordered list of keyed values. Duplicate keys stay. A list is filled by appending, in arrival order, and
/// [`Entries::group`] then lists it as Coraza's `Map` does: the keys in the order of their first arrival, and under
/// each key its values in the order they came (D141, `coraza v3.9.0:internal/collections/map.go:192-215`). Each intake
/// step groups the lists it filled once, when it is done, so a list is grouped before any rule reads it. Lookups are
/// linear scans, because a request has few values and a hash map would cost an allocation per collection.
///
/// An argument list also holds aliases: the entries again under the name PHP gives them, where it differs (D124).
/// They are apart from the entries, as Coraza keeps them (`coraza v3.9.0:internal/collections/map.go:31-33`): a
/// lookup by key and a name listing see them, [`Entries::iter`], [`Entries::len`] and so the sizes and the limits do
/// not.
#[derive(Debug, Default)]
pub(crate) struct Entries<'request> {
    entries: Vec<Entry<'request>>,
    aliases: Vec<Entry<'request>>,
}

/// Whether two keys are the same bytes at the same address: then they are equal, and no byte of either is read to say
/// so ([`grouped_order`], D143).
pub(super) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::ptr::eq(a.as_ptr(), b.as_ptr())
}

/// The indices of `keys` in the order D141 lists values: the keys in the order of their first arrival, and under each
/// its values in the order they came. Two stable sorts, O(n log n) however many values there are: the indices by key,
/// which leaves each key's values in arrival order and its first arrival at the front of its run, then the runs by that
/// first arrival.
///
/// `same` says that two keys are one key without comparing them (an equivalence that implies `==`: [`same_bytes`]). A
/// block of consecutive entries under one such key, as the header lines of a part are under its form name (D143), is
/// sorted as one entry, so that comparing keys, which costs their length, takes place between blocks and not between
/// the entries of one. The number of key comparisons is then the same for a block of one entry and for a block of ten
/// thousand.
pub(super) fn grouped_order<K: Ord>(keys: &[K], same: impl Fn(&K, &K) -> bool) -> Vec<usize> {
    let key = |at: usize| keys.get(at);
    let same = &same;
    // The block of `start`: it, and the entries after it under the same key.
    let block = move |start: usize| {
        (start..keys.len()).take_while(move |&at| {
            key(start)
                .zip(key(at))
                .is_some_and(|(first, this)| same(first, this))
        })
    };
    let starts_block = |at: usize| {
        at.checked_sub(1)
            .and_then(key)
            .zip(key(at))
            .is_none_or(|(before, this)| !same(before, this))
    };
    let mut by_key: Vec<usize> = (0..keys.len()).filter(|&at| starts_block(at)).collect();
    by_key.sort_by(|&a, &b| key(a).cmp(&key(b)));
    let mut runs: Vec<&[usize]> = by_key.chunk_by(|&a, &b| key(a) == key(b)).collect();
    runs.sort_by_key(|run| run.first().copied());
    runs.into_iter()
        .flatten()
        .flat_map(|&start| block(start))
        .collect()
}

impl<'request> Entries<'request> {
    /// Appends an entry. The list is not grouped until [`Self::group`].
    pub(super) fn push(
        &mut self,
        ids: &mut Ids,
        name: Cow<'request, [u8]>,
        value: Cow<'request, [u8]>,
    ) {
        self.entries
            .push(Entry::new(Name::own(name), value, ids.next(), ids));
    }

    /// [`Self::push`] under a name other entries share (D143).
    pub(super) fn push_shared(
        &mut self,
        ids: &mut Ids,
        name: &Rc<SharedName>,
        value: Cow<'request, [u8]>,
    ) {
        let name = Name::Shared(Rc::clone(name));
        self.entries.push(Entry::new(name, value, ids.next(), ids));
    }

    /// Puts the values of a key together, at the key's first arrival, and keeps the values of a key in arrival order
    /// (D141), by [`grouped_order`].
    pub(super) fn group(&mut self) {
        let keys: Vec<&[u8]> = self.entries.iter().map(Entry::folded).collect();
        let order = grouped_order(&keys, |a, b| same_bytes(a, b));
        let mut slots: Vec<Option<Entry<'request>>> = std::mem::take(&mut self.entries)
            .into_iter()
            .map(Some)
            .collect();
        self.entries = order
            .into_iter()
            .filter_map(|at| slots.get_mut(at).and_then(Option::take))
            .collect();
    }

    /// [`Self::push`] for an argument, which PHP may file under another name: `Add` then `addPHPAlias`
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:920-950`). The alias is the same value, with the same
    /// identity, so the transform cache serves both (D51). It costs nothing to a name PHP keeps; for one it renames, it
    /// copies the name, and the value when the value is itself a copy.
    pub(super) fn push_argument(
        &mut self,
        ids: &mut Ids,
        name: Cow<'request, [u8]>,
        value: Cow<'request, [u8]>,
    ) {
        let alias = super::target::php_name(&name).map(|alias| Name::own(Cow::Owned(alias)));
        self.file(ids, Name::own(name), alias, value);
    }

    /// [`Self::push_argument`] under a name other entries share: the aliases share its PHP name too, so the entries
    /// of a part cost no copy of either (D233). The value is still copied for the alias.
    pub(super) fn push_shared_argument(
        &mut self,
        ids: &mut Ids,
        name: &Rc<SharedName>,
        value: Cow<'request, [u8]>,
    ) {
        let alias = name.alias().map(|alias| Name::Shared(Rc::clone(alias)));
        self.file(ids, Name::Shared(Rc::clone(name)), alias, value);
    }

    /// Appends an argument, and before it its alias when it has one, which is the same value with the same identity.
    fn file(
        &mut self,
        ids: &mut Ids,
        name: Name<'request>,
        alias: Option<Name<'request>>,
        value: Cow<'request, [u8]>,
    ) {
        let value_id = ids.next();
        if let Some(alias) = alias {
            self.aliases
                .push(Entry::new(alias, value.clone(), value_id, ids));
        }
        self.entries.push(Entry::new(name, value, value_id, ids));
    }

    /// The entries, without the aliases.
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, Entry<'request>> {
        self.entries.iter()
    }

    /// The entries, then the aliases when `aliases` is set: what `FindAll`, or a lookup by key, walks.
    pub(crate) fn iter_with(
        &self,
        aliases: bool,
    ) -> std::iter::Chain<
        std::slice::Iter<'_, Entry<'request>>,
        std::slice::Iter<'_, Entry<'request>>,
    > {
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

impl<'request> Entry<'request> {
    fn new(
        name: Name<'request>,
        value: Cow<'request, [u8]>,
        value_id: ValueId,
        ids: &mut Ids,
    ) -> Self {
        Self {
            name,
            value,
            value_id,
            name_id: ids.next(),
        }
    }
}

/// Fails when `fill`, which takes a list of names, takes more than 24 times as long for eight times the names: linear
/// work takes about 8 times, a quadratic one 64. The names are all distinct, then two alternating. The time of each size
/// is the fastest of five runs, which is steady on a loaded machine.
#[cfg(test)]
pub(super) fn assert_grows_in_proportion(fill: impl Fn(&[Vec<u8>])) {
    const SMALL: usize = 8_000;
    let time = |count: usize, key: &dyn Fn(usize) -> Vec<u8>| {
        let names: Vec<Vec<u8>> = (0..count).map(key).collect();
        (0..5)
            .map(|_| {
                let started = std::time::Instant::now();
                fill(&names);
                started.elapsed()
            })
            .min()
            .unwrap_or_default()
    };
    let distinct = |i: usize| format!("k{i}").into_bytes();
    let alternating = |i: usize| {
        if i.is_multiple_of(2) {
            b"a".to_vec()
        } else {
            b"b".to_vec()
        }
    };
    for (what, key) in [
        ("distinct", &distinct as &dyn Fn(usize) -> Vec<u8>),
        ("alternating", &alternating),
    ] {
        let small = time(SMALL, key);
        let large = time(SMALL * 8, key);
        assert!(
            large < small * 24,
            "{what}: {SMALL} names took {small:?}, {} took {large:?}",
            SMALL * 8
        );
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
    fn group_puts_a_keys_values_together_at_its_first_arrival() {
        let mut ids = Ids::default();
        let mut entries = Entries::default();
        for (name, value) in [("a", "1"), ("b", "2"), ("A", "3"), ("c", "4"), ("b", "5")] {
            entries.push(
                &mut ids,
                Cow::Borrowed(name.as_bytes()),
                Cow::Borrowed(value.as_bytes()),
            );
        }
        entries.group();
        let listed: Vec<_> = entries.iter().map(|e| &*e.value).collect();
        assert_eq!(listed, [&b"1"[..], b"3", b"2", b"5", b"4"]);
    }

    /// Grouping costs O(n log n): see [`assert_grows_in_proportion`]. Scanning for each new key and shifting for each
    /// repeated one (D141 as first written) took sixty-four times as long for eight times the entries: a multipart
    /// body of 128k parts took 6 to 10 seconds.
    #[test]
    fn grouping_a_list_takes_time_in_proportion_to_its_size() {
        assert_grows_in_proportion(|names| {
            let mut ids = Ids::default();
            let mut entries = Entries::default();
            for name in names {
                entries.push(&mut ids, Cow::Borrowed(name), Cow::Borrowed(b"v"));
            }
            entries.group();
        });
    }

    /// A key that counts each comparison of its content, as [`grouped_order`] makes them: `content` is what `Ord` and
    /// `Eq` read, `identity` what the test's `same` reads.
    struct Counted<'counter> {
        content: u8,
        identity: u32,
        compared: &'counter std::cell::Cell<usize>,
    }

    impl PartialEq for Counted<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.compared.set(self.compared.get() + 1);
            self.content == other.content
        }
    }
    impl Eq for Counted<'_> {}
    impl PartialOrd for Counted<'_> {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Counted<'_> {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.compared.set(self.compared.get() + 1);
            self.content.cmp(&other.content)
        }
    }

    /// The order of `blocks`, a list of (content, identity, length) in arrival, and the comparisons it took.
    fn order_of(blocks: &[(u8, u32, usize)]) -> (Vec<usize>, usize) {
        let compared = std::cell::Cell::new(0);
        let counter = &compared;
        let keys: Vec<Counted<'_>> = blocks
            .iter()
            .flat_map(|&(content, identity, length)| {
                std::iter::repeat_with(move || Counted {
                    content,
                    identity,
                    compared: counter,
                })
                .take(length)
            })
            .collect();
        let order = grouped_order(&keys, |a, b| a.identity == b.identity);
        (order, compared.get())
    }

    /// D143: the entries of a part, up to 10000 header lines, point at one name, and comparing names costs their
    /// length: they are sorted as one entry. A block of ten thousand takes no comparison at all.
    #[test]
    fn entries_under_one_key_by_identity_are_not_compared_with_each_other() {
        let (order, compared) = order_of(&[(7, 1, 10_000)]);
        assert_eq!(order, (0..10_000).collect::<Vec<_>>());
        assert_eq!(compared, 0);
    }

    /// The comparisons are between blocks: as many for blocks of one entry as for blocks of a thousand.
    #[test]
    fn the_comparisons_do_not_grow_with_the_size_of_the_blocks() {
        let blocks = |length: usize| -> Vec<(u8, u32, usize)> {
            (0..40u32)
                .map(|identity| (u8::try_from(identity % 5).unwrap_or(0), identity, length))
                .collect()
        };
        let (_, alone) = order_of(&blocks(1));
        let (order, long) = order_of(&blocks(1_000));
        assert_eq!(alone, long);
        assert!(alone > 0);
        assert_eq!(order.len(), 40_000);
    }

    /// Keys that are equal and not the same go together all the same, at the first arrival of the key, and the blocks
    /// keep their entries in order.
    #[test]
    fn blocks_of_equal_keys_are_joined_at_the_first_arrival() {
        let (order, _) = order_of(&[(1, 10, 2), (2, 20, 1), (1, 30, 2), (1, 31, 1), (3, 40, 1)]);
        assert_eq!(order, [0, 1, 3, 4, 5, 2, 6]);
    }

    /// A block is the entries next to one another: the same key twice with another between is two blocks.
    #[test]
    fn the_same_identity_apart_is_two_blocks_joined_by_content() {
        let (order, _) = order_of(&[(1, 10, 2), (2, 20, 1), (1, 10, 1)]);
        assert_eq!(order, [0, 1, 3, 2]);
    }

    #[test]
    fn no_entries_have_no_order() {
        assert_eq!(order_of(&[]), (vec![], 0));
    }

    #[test]
    fn bytes_are_the_same_when_they_start_at_one_address_and_are_as_long() {
        let bytes = b"abcd";
        assert!(same_bytes(bytes, bytes));
        assert!(same_bytes(&bytes[1..3], &bytes[1..3]));
        assert!(!same_bytes(&bytes[..2], &bytes[..3]));
        assert!(!same_bytes(&bytes[..2], &bytes[2..]));
        let copy = vec![b'a', b'b', b'c', b'd'];
        assert!(!same_bytes(bytes, &copy));
    }

    /// D143 through [`Entries::group`]: the lines of a part under its name, and the same name read twice in two parts,
    /// as two names of equal bytes that are not one `Rc`.
    #[test]
    fn group_keeps_the_order_of_shared_names_by_first_arrival() {
        let mut ids = Ids::default();
        let mut entries = Entries::default();
        let (a, upper, b, again) = (
            Name::shared(b"a".to_vec()),
            Name::shared(b"B".to_vec()),
            Name::shared(b"b".to_vec()),
            Name::shared(b"a".to_vec()),
        );
        for (name, value) in [
            (&a, "1"),
            (&a, "2"),
            (&upper, "3"),
            (&again, "4"),
            (&b, "5"),
            (&a, "6"),
        ] {
            entries.push_shared(&mut ids, name, Cow::Borrowed(value.as_bytes()));
        }
        entries.group();
        let listed: Vec<_> = entries.iter().map(|e| &*e.value).collect();
        assert_eq!(listed, [&b"1"[..], b"2", b"4", b"6", b"3", b"5"]);
    }

    /// What the counting tests cannot say, that [`Entries::group`] gives `grouped_order` the identity of the names: ten
    /// thousand lines of one part under a name of 1 MiB took a third of a second to group, and take about a millisecond. The
    /// margin is tenfold at the least, where that of [`assert_grows_in_proportion`] is threefold.
    #[test]
    fn grouping_does_not_read_a_name_shared_by_its_entries() {
        let time = |name: Vec<u8>| {
            let name = Name::shared(name);
            (0..3)
                .map(|_| {
                    let mut ids = Ids::default();
                    let mut entries = Entries::default();
                    for _ in 0..10_000 {
                        entries.push_shared(&mut ids, &name, Cow::Borrowed(b"v"));
                    }
                    let started = std::time::Instant::now();
                    entries.group();
                    started.elapsed()
                })
                .min()
                .unwrap_or_default()
        };
        let short = time(b"a".to_vec());
        let long = time(vec![b'a'; 256 * 1024]);
        assert!(
            long < short * 20 + std::time::Duration::from_millis(5),
            "one byte took {short:?}, 1 MiB took {long:?}"
        );
    }

    /// D233: a key that sits in several collections has one `VARIABLE:name` for each variable whose matches are named,
    /// whichever asked first.
    #[test]
    fn a_shared_name_is_joined_once_for_each_variable() {
        let name = Name::shared(b"Aa".to_vec());
        let asked = [
            (Variable::Args, &b"ARGS:Aa"[..]),
            (Variable::Files, b"FILES:Aa"),
            (Variable::MultipartPartHeaders, b"MULTIPART_PART_HEADERS:Aa"),
        ];
        let first: Vec<_> = asked
            .iter()
            .map(|(variable, _)| Rc::clone(name.joined(*variable)))
            .collect();
        for ((variable, expected), joined) in asked.iter().zip(&first) {
            assert_eq!(joined.bytes(), *expected);
            assert!(Rc::ptr_eq(name.joined(*variable), joined), "{expected:?}");
        }
        assert_eq!(name.joined(Variable::Args).folded(), b"args:aa");
        assert_eq!(
            name.joined_variables(),
            [
                Variable::Args,
                Variable::Files,
                Variable::MultipartPartHeaders
            ]
        );
    }

    /// What a name has built does not make it another name.
    #[test]
    fn shared_names_are_equal_when_their_keys_are() {
        let read = Name::shared(b"Aa".to_vec());
        assert_eq!(read.joined(Variable::Args).bytes(), b"ARGS:Aa");
        assert!(read.alias().is_none());
        assert_eq!(read, Name::shared(b"Aa".to_vec()));
        assert_ne!(read, Name::shared(b"aa".to_vec()));
    }

    #[test]
    fn ids_stop_at_the_maximum() {
        let mut ids = Ids(u32::MAX);
        assert_eq!(ids.next(), ValueId(u32::MAX));
        assert_eq!(ids.next(), ValueId(u32::MAX));
    }
}
