//! `MATCHED_VARS`, `MATCHED_VAR` and `MATCHED_VAR_NAME`: what the links of a rule matched
//! (`coraza v3.9.0:internal/corazawaf/transaction.go:627-659`, `matchVariable`), D57 as D120 and D129 amend it.

use std::borrow::Cow;
use std::cell::OnceCell;

use super::entries::Ids;
use crate::seclang::Variable;
use crate::transform::{Transformation, ValueId};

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
pub(crate) struct Match<'a> {
    variable: Variable,
    /// As the request spelled it, even empty; `None` for a value with no key (a scalar, a count).
    key: Option<Cow<'a, [u8]>>,
    /// `NAME` or `NAME:key`, once read.
    name: OnceCell<Vec<u8>>,
    pub(crate) value: Cow<'a, [u8]>,
    pub(crate) value_id: ValueId,
    /// The identity of the name as a value, for `MATCHED_VAR_NAME`.
    pub(crate) name_id: ValueId,
}

impl Match<'_> {
    /// `NAME:key` for a value under a key, even an empty one, `NAME` for a value with none (`transaction.go:633-636`).
    pub(crate) fn name(&self) -> &[u8] {
        self.name.get_or_init(|| {
            let prefix = self.variable.name().as_bytes();
            match &self.key {
                Some(key) => [prefix, b":", key].concat(),
                None => prefix.to_vec(),
            }
        })
    }

    /// The name as lookups compare it: lowercase, a copy only when lowercasing changes it.
    pub(crate) fn folded(&self) -> Cow<'_, [u8]> {
        Transformation::Lowercase.apply(self.name()).value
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
    pub(super) fn push(
        &mut self,
        ids: &mut Ids,
        variable: Variable,
        key: Option<Cow<'a, [u8]>>,
        value: Cow<'a, [u8]>,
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
            Variable::Args,
            Some(Cow::Borrowed(b"Foo")),
            Cow::Borrowed(b"1"),
        );
        let all: Vec<_> = matched
            .iter()
            .map(|m| (m.name(), m.folded().into_owned()))
            .collect();
        assert_eq!(all, [(&b"ARGS:Foo"[..], b"args:foo".to_vec())]);
    }

    /// `transaction.go:633-636`: `NAME:key`, or `NAME` without a key; built on the first read, not at the match.
    #[test]
    fn a_name_is_built_when_first_read() {
        let mut matched = MatchedVars::default();
        let mut ids = Ids::default();
        matched.push(
            &mut ids,
            Variable::Args,
            Some(Cow::Borrowed(b"Foo")),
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
