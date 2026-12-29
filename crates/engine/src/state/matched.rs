// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `MATCHED_VARS`, `MATCHED_VAR` and `MATCHED_VAR_NAME`: what the links of a rule matched
//! (`coraza v3.9.0:internal/corazawaf/transaction.go:627-659`, `matchVariable`), D57 as D120 and D129 amend it.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

use super::entries::{Ids, SharedName, grouped_order, same_bytes};
use super::select::Text;
use crate::MatchedValue;
use crate::seclang::Variable;
use crate::transform::{ValueId, fold_key};

/// The key a match was made at, as the request spelled it (D120): borrowed or copied bytes, or a key that many entries
/// share, which a match points at (D143).
#[derive(Debug)]
pub(crate) enum Key<'request> {
    Bytes(Cow<'request, [u8]>),
    Shared(Rc<SharedName>),
}

impl Key<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Shared(shared) => shared.bytes(),
        }
    }

    /// The key as a verdict keeps it: the one copy every logged match at a shared key points at, found without reading
    /// the key (D236), else the one `kept` holds.
    fn kept(&self, kept: &mut Kept) -> Arc<[u8]> {
        match self {
            Self::Bytes(bytes) => kept.hold(bytes),
            Self::Shared(shared) => Arc::clone(shared.kept()),
        }
    }
}

impl<'request> From<Cow<'request, [u8]>> for Key<'request> {
    fn from(bytes: Cow<'request, [u8]>) -> Self {
        Self::Bytes(bytes)
    }
}

/// The keys and values the logged rules of a transaction matched, each held once: rules match the same values, and a
/// copy per rule takes memory in proportion to the rules times the request (D238). Ordered, not hashed: a client picks
/// the bytes, and an order needs no secret to stay fast.
#[derive(Debug, Default)]
pub(super) struct Kept(BTreeSet<Arc<[u8]>>);

impl Kept {
    /// The one copy of `bytes`, made on the first call for them.
    fn hold(&mut self, bytes: &[u8]) -> Arc<[u8]> {
        if let Some(held) = self.0.get(bytes) {
            return Arc::clone(held);
        }
        let held = Arc::from(bytes);
        self.0.insert(Arc::clone(&held));
        held
    }
}

/// One match: what matched (`ARGS` at `Foo`) and the value the operator saw, with their identities.
///
/// The key and the value borrow what the request or the program holds when the evaluator did not have to copy
/// them: a key the collections own, a value a transformation changed (D120). The name `MATCHED_VAR_NAME` and
/// `MATCHED_VARS` show, `ARGS:Foo`, is built when a rule first reads it, which a rule that only matches never does.
///
/// Unlike an [`Entry`](super::entries::Entry), a match does not keep its lowercased name: a match is recorded at
/// every rule that matches, and a rule looks `MATCHED_VARS` up by key or by regex almost never (CRS reads every
/// match, or `MATCHED_VAR`), so [`Match::folded`] lowercases the name when a lookup asks for it (D120).
#[derive(Debug)]
pub(crate) struct Match<'request> {
    variable: Variable,
    /// As the request spelled it, even empty; `None` for a value with no key (a scalar, a count).
    key: Option<Key<'request>>,
    /// `NAME` or `NAME:key`, once read; unused for a shared key, whose [`SharedName::joined`] serves every match.
    name: OnceCell<Vec<u8>>,
    pub(crate) value: Cow<'request, [u8]>,
    pub(crate) value_id: ValueId,
    /// The identity of the name as a value, for `MATCHED_VAR_NAME`.
    pub(crate) name_id: ValueId,
}

impl<'request> Match<'request> {
    /// The name the match shares with the other matches of its variable at the key, if the key is shared
    /// (`transaction.go:645-652`, D143).
    fn joined(&self) -> Option<&Rc<SharedName>> {
        match &self.key {
            Some(Key::Shared(shared)) => Some(shared.joined(self.variable)),
            _ => None,
        }
    }

    /// `NAME:key` for a value under a key, even an empty one, `NAME` for a value with none (`transaction.go:633-636`).
    pub(crate) fn name(&self) -> &[u8] {
        if let Some(joined) = self.joined() {
            return joined.bytes();
        }
        self.name.get_or_init(|| {
            let prefix = self.variable.name().as_bytes();
            match &self.key {
                Some(key) => [prefix, b":", key.bytes()].concat(),
                None => prefix.to_vec(),
            }
        })
    }

    /// The name as the key of a selection: a pointer when the matches at the key share it, so that a link on
    /// `MATCHED_VARS` that matches each of them keeps no copy of it either (D143).
    pub(crate) fn name_text(&self) -> Text<'_, 'request> {
        match self.joined() {
            Some(joined) => Text::Shared(joined),
            None => Text::Transient(Cow::Borrowed(self.name())),
        }
    }

    /// The match as the verdict keeps it, made when a logged rule matched: its key and its value, copied unless an
    /// earlier match left the same bytes in `kept` (D150, D238). A value that is its own key, as in `ARGS_NAMES`, is
    /// not looked up again.
    pub(super) fn snapshot(&self, kept: &mut Kept) -> MatchedValue {
        let key = self.key.as_ref().map(|key| key.kept(kept));
        let value = match &key {
            Some(key) if **key == *self.value => Arc::clone(key),
            _ => kept.hold(&self.value),
        };
        MatchedValue {
            variable: self.variable.name(),
            key,
            value,
        }
    }

    /// The name as lookups compare it: folded as every key is ([`fold_key`]), a copy only when folding changes it.
    pub(crate) fn folded(&self) -> Cow<'_, [u8]> {
        match self.joined() {
            Some(joined) => Cow::Borrowed(joined.folded()),
            None => fold_key(self.name()),
        }
    }
}

/// The matches of the current rule, in the order they were made. Also the last one, which `MATCHED_VAR` and
/// `MATCHED_VAR_NAME` read, and the last match of the rules before.
///
/// A rule lists `MATCHED_VARS` grouped by name as every keyed collection is (D141), but a match is only appended: a
/// rule that matches many values (CRS 922150 matches one line per multipart part) would pay a scan per match. The
/// list is grouped by [`MatchedVars::grouped`] where order is observable, when a link selects it; the first match
/// and the first match of a name, which the macros read, are the same grouped or not.
#[derive(Debug, Default)]
pub(crate) struct MatchedVars<'request> {
    matches: Vec<Match<'request>>,
    /// The last match of an earlier rule: `MATCHED_VAR` and `MATCHED_VAR_NAME` outlive the reset of `MATCHED_VARS`.
    previous: Option<Match<'request>>,
}

impl<'request> MatchedVars<'request> {
    pub(super) fn push(
        &mut self,
        ids: &mut Ids,
        variable: Variable,
        key: Option<Key<'request>>,
        value: Cow<'request, [u8]>,
    ) {
        self.matches.push(Match {
            variable,
            key,
            name: OnceCell::new(),
            value,
            value_id: ids.next(),
            name_id: ids.next(),
        });
    }

    /// Empties `MATCHED_VARS`, keeping its last match for `MATCHED_VAR` and `MATCHED_VAR_NAME`.
    pub(super) fn clear(&mut self) {
        if let Some(last) = self.matches.pop() {
            self.previous = Some(last);
        }
        self.matches.clear();
    }

    /// `MATCHED_VARS` in the order the matches were made.
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, Match<'request>> {
        self.matches.iter()
    }

    /// `MATCHED_VARS` as a rule lists it: grouped by name (D141), by [`grouped_order`]. O(n log n).
    pub(crate) fn grouped(&self) -> Vec<&Match<'request>> {
        let keys: Vec<_> = self.matches.iter().map(Match::folded).collect();
        grouped_order(&keys, |a, b| same_bytes(a, b))
            .into_iter()
            .filter_map(|at| self.matches.get(at))
            .collect()
    }

    /// The match `MATCHED_VAR` and `MATCHED_VAR_NAME` read: the last one, of this rule or of an earlier one.
    pub(crate) fn last(&self) -> Option<&Match<'request>> {
        self.matches.last().or(self.previous.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::super::entries::assert_grows_in_proportion;
    use super::*;

    #[test]
    fn a_name_is_kept_as_given_and_folded_on_lookup() {
        let mut matched = MatchedVars::default();
        matched.push(
            &mut Ids::default(),
            Variable::Args,
            Some(Cow::Borrowed(&b"Foo"[..]).into()),
            Cow::Borrowed(b"1"),
        );
        let all: Vec<_> = matched
            .iter()
            .map(|m| (m.name(), m.folded().into_owned()))
            .collect();
        assert_eq!(all, [(&b"ARGS:Foo"[..], b"args:foo".to_vec())]);
    }

    #[test]
    fn grouped_lists_a_names_matches_together_at_its_first_match() {
        let mut matched = MatchedVars::default();
        let mut ids = Ids::default();
        for (key, value) in [("a", "1"), ("b", "2"), ("A", "3"), ("c", "4"), ("b", "5")] {
            matched.push(
                &mut ids,
                Variable::Args,
                Some(Cow::Borrowed(key.as_bytes()).into()),
                Cow::Borrowed(value.as_bytes()),
            );
        }
        let grouped: Vec<_> = matched.grouped().iter().map(|m| &*m.value).collect();
        assert_eq!(grouped, [&b"1"[..], b"3", b"2", b"5", b"4"]);
        let made: Vec<_> = matched.iter().map(|m| &*m.value).collect();
        assert_eq!(made, [&b"1"[..], b"2", b"3", b"4", b"5"]);
        assert_eq!(matched.last().map(|m| &*m.value), Some(&b"5"[..]));
    }

    /// CRS 922150 matches one `MULTIPART_PART_HEADERS` line per part, so a body of 128k parts makes 128k matches of
    /// distinct names: a scan per match took 26 seconds. Grouping them costs O(n log n)
    /// ([`assert_grows_in_proportion`]).
    #[test]
    fn matching_and_grouping_take_time_in_proportion_to_the_matches() {
        assert_grows_in_proportion(|names| {
            let mut matched = MatchedVars::default();
            let mut ids = Ids::default();
            for name in names {
                matched.push(
                    &mut ids,
                    Variable::MultipartPartHeaders,
                    Some(Cow::Borrowed(name.as_slice()).into()),
                    Cow::Borrowed(b"v"),
                );
            }
            assert_eq!(matched.grouped().len(), names.len());
        });
    }

    /// `transaction.go:633-636`: `NAME:key`, or `NAME` without a key; built on the first read, not at the match.
    #[test]
    fn a_name_is_built_when_first_read() {
        let mut matched = MatchedVars::default();
        let mut ids = Ids::default();
        matched.push(
            &mut ids,
            Variable::Args,
            Some(Cow::Borrowed(&b"Foo"[..]).into()),
            Cow::Borrowed(b"1"),
        );
        matched.push(
            &mut ids,
            Variable::RequestMethod,
            None,
            Cow::Borrowed(b"GET"),
        );
        assert!(matched.iter().all(|m| m.name.get().is_none()));
        let names: Vec<_> = matched.iter().map(Match::name).collect();
        assert_eq!(names, [&b"ARGS:Foo"[..], b"REQUEST_METHOD"]);
    }
}
