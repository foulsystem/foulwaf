//! `MATCHED_VARS`: what the links of the current rule matched (`coraza 4e7f9751:internal/corazawaf/transaction.go:555-573`,
//! `matchVariable`), D57 as D120 amends it.

use std::borrow::Cow;

use super::entries::Ids;
use crate::transform::{Transformation, ValueId};

/// One match: the name of what matched (`ARGS:Foo`) and the value the operator saw, with its identity.
///
/// Unlike an [`Entry`](super::entries::Entry), a match does not keep its lowercased name: a match is recorded at
/// every rule that matches, and a rule looks `MATCHED_VARS` up by key or by regex almost never (CRS reads every
/// match, or `MATCHED_VAR`), so [`Match::folded`] lowercases the name when a lookup asks for it (D120).
#[derive(Debug)]
pub(crate) struct Match {
    /// `NAME` or `NAME:key`, with the key as the request spelled it.
    pub(crate) name: Vec<u8>,
    pub(crate) value: Vec<u8>,
    pub(crate) value_id: ValueId,
}

impl Match {
    /// The name as lookups compare it: lowercase, a copy only when lowercasing changes it.
    pub(crate) fn folded(&self) -> Cow<'_, [u8]> {
        Transformation::Lowercase.apply(&self.name).value
    }
}

/// The matches of the current rule, in the order its links made them.
#[derive(Debug, Default)]
pub(crate) struct MatchedVars(Vec<Match>);

impl MatchedVars {
    pub(super) fn push(&mut self, ids: &mut Ids, name: Vec<u8>, value: Vec<u8>) {
        self.0.push(Match {
            name,
            value,
            value_id: ids.next(),
        });
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, Match> {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_kept_as_given_and_folded_on_lookup() {
        let mut matched = MatchedVars::default();
        matched.push(&mut Ids::default(), b"ARGS:Foo".to_vec(), b"1".to_vec());
        let all: Vec<_> = matched
            .iter()
            .map(|m| (&*m.name, m.folded().into_owned()))
            .collect();
        assert_eq!(all, [(&b"ARGS:Foo"[..], b"args:foo".to_vec())]);
    }
}
