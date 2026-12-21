//! `MATCHED_VARS`, `MATCHED_VAR` and `MATCHED_VAR_NAME`: what the links of a rule matched
//! (`coraza 4e7f9751:internal/corazawaf/transaction.go:555-573`, `matchVariable`), D57 as D120 amends it.

use std::borrow::Cow;

use super::entries::Ids;
use crate::transform::{Transformation, ValueId};

/// One match: the name of what matched (`ARGS:Foo`) and the value the operator saw, with their identities.
///
/// The value borrows what the request or the program holds when no transformation changed it, and is the
/// evaluator's copy otherwise (D120).
///
/// Unlike an [`Entry`](super::entries::Entry), a match does not keep its lowercased name: a match is recorded at
/// every rule that matches, and a rule looks `MATCHED_VARS` up by key or by regex almost never (CRS reads every
/// match, or `MATCHED_VAR`), so [`Match::folded`] lowercases the name when a lookup asks for it (D120).
#[derive(Debug)]
pub(crate) struct Match<'a> {
    /// `NAME` or `NAME:key`, with the key as the request spelled it.
    pub(crate) name: Vec<u8>,
    pub(crate) value: Cow<'a, [u8]>,
    pub(crate) value_id: ValueId,
    /// The identity of the name as a value, for `MATCHED_VAR_NAME`.
    pub(crate) name_id: ValueId,
}

impl Match<'_> {
    /// The name as lookups compare it: lowercase, a copy only when lowercasing changes it.
    pub(crate) fn folded(&self) -> Cow<'_, [u8]> {
        Transformation::Lowercase.apply(&self.name).value
    }
}

/// The matches of the current rule, in the order its links made them, and the last match of the rules before.
#[derive(Debug, Default)]
pub(crate) struct MatchedVars<'a> {
    matches: Vec<Match<'a>>,
    /// The last match of an earlier rule: `MATCHED_VAR` and `MATCHED_VAR_NAME` outlive the reset of `MATCHED_VARS`.
    previous: Option<Match<'a>>,
}

impl<'a> MatchedVars<'a> {
    pub(super) fn push(&mut self, ids: &mut Ids, name: Vec<u8>, value: Cow<'a, [u8]>) {
        self.matches.push(Match {
            name,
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

    /// `MATCHED_VARS`.
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, Match<'a>> {
        self.matches.iter()
    }

    /// The match `MATCHED_VAR` and `MATCHED_VAR_NAME` read: the last one, of this rule or of an earlier one.
    pub(crate) fn last(&self) -> Option<&Match<'a>> {
        self.matches.last().or(self.previous.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_kept_as_given_and_folded_on_lookup() {
        let mut matched = MatchedVars::default();
        matched.push(
            &mut Ids::default(),
            b"ARGS:Foo".to_vec(),
            Cow::Borrowed(b"1"),
        );
        let all: Vec<_> = matched
            .iter()
            .map(|m| (&*m.name, m.folded().into_owned()))
            .collect();
        assert_eq!(all, [(&b"ARGS:Foo"[..], b"args:foo".to_vec())]);
    }
}
