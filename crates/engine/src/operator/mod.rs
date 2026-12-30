// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The operators of the CRS profile, evaluated on transformed bytes (D56).
//!
//! The closed set of operators is [`Matcher`], which the compiler builds (D2); this module gives it [`Matcher::evaluate`]
//! and gives [`Link`] [`Link::bind`], which expands the operand once and applies `!`. Nothing here is wired to a transaction: the
//! evaluator owns that, through two seams:
//!
//! - [`Captures`], what `@rx`, `@pm` and `@detectSQLi` hand the transaction for `TX:0` onwards, [`captures::CAPACITY`] of them at most;
//! - [`MacroSource`], what an operand's `%{tx.x}` reads.
//!
//! Every operator follows its Go twin at `coraza v3.9.0:internal/operators/` (behaviour only, D24); each file cites
//! its lines. Nothing here panics (D10) and the match path allocates only where its documentation says.

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod byte_range;
mod captures;
mod encoding;
mod expand;
mod fold;
mod ip;
pub mod libinjection;
mod number;
mod pm;
mod present;
mod rx;
mod text;

pub(crate) use byte_range::ByteRange;
pub(crate) use captures::Captures;
pub(crate) use expand::{MacroSource, expand, literal};
pub(crate) use fold::{FoldKey, Folds};
pub(crate) use ip::IpList;
pub(crate) use number::{atoi, relative_change};
pub(crate) use pm::PhraseSet;
pub(crate) use present::ByteSet;
use present::Present;

use crate::compile::TableParts;
use crate::compile::ir::{Link, Matcher};

/// What an evaluation reads besides the value: the interned operands and the transaction behind `%{...}`.
///
/// `macros` is a shared borrow of the collections (D57), so an `Env` is built per link, after the selection and before
/// the writes the match calls for, and dropped before them; see [`Selected`](crate::state::select::Selected).
pub(crate) struct Env<'collections> {
    /// The program's tables: `Matcher` holds ids into them.
    pub(crate) tables: &'collections TableParts,
    pub(crate) macros: &'collections dyn MacroSource,
}

/// The scratch space an evaluation expands operands into and folds values into; keep one per transaction and it
/// stops allocating (D51).
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    /// The operand of `@eq`, `@streq` and the like, macros expanded.
    operand: Vec<u8>,
    /// The folded copies of the values `@rx` reads as characters (D203).
    folds: Folds,
    /// The bytes of the values `@rx` reads (D265).
    present: Present,
}

impl Matcher {
    /// Whether the operator matches `value`, the value as the link's transformations left it.
    ///
    /// This expands the operand on each call; a link that inspects several values binds once instead
    /// ([`Link::bind`]).
    ///
    /// With `captures`, an `@rx` or `@pm` that matches fills them and one that does not leaves them as they were,
    /// and a `@detectSQLi` that matches fills `TX:0` with the fingerprint; the other operators leave them alone. The
    /// result is the operator's own: `!` is not applied here, see [`Bound::matches`].
    ///
    /// An id the tables do not hold, which the compiler never produces, matches nothing.
    #[cfg(test)]
    pub(crate) fn evaluate(
        &self,
        value: &[u8],
        env: &Env<'_>,
        scratch: &mut Scratch,
        captures: Option<&mut Captures>,
    ) -> bool {
        let Scratch { operand, folds, .. } = scratch;
        let operand = self.operand(env, operand);
        self.run(value, None, env.tables, operand, folds, captures)
    }

    /// The operand of `@eq`, `@streq` and the like, macros expanded; `None` for the operators with none, and for an
    /// id the tables do not hold.
    fn operand<'operand>(
        &self,
        env: &'operand Env<'_>,
        buffer: &'operand mut Vec<u8>,
    ) -> Option<&'operand [u8]> {
        match self {
            Self::Numeric { operand, .. } | Self::Text { operand, .. } => {
                let template = env.tables.templates.get(operand.0)?;
                Some(expand::expand(template, env.macros, buffer))
            }
            Self::Rx { .. }
            | Self::ByteRange(_)
            | Self::Always
            | Self::Pm(_)
            | Self::DetectSqli
            | Self::DetectXss
            | Self::ValidateUrlEncoding
            | Self::ValidateUtf8Encoding
            | Self::IpMatch(_) => None,
        }
    }

    /// `fold` names `value` for what is kept of it, as in [`Self::matches`]: `None` when nothing identifies it.
    fn run(
        &self,
        value: &[u8],
        fold: Option<FoldKey>,
        tables: &TableParts,
        operand: Option<&[u8]>,
        folds: &mut Folds,
        captures: Option<&mut Captures>,
    ) -> bool {
        match self {
            Self::Rx { rx, .. } => rx.matches(&tables.regexes, value, folds, fold, captures),
            Self::Numeric { operator, .. } => {
                operand.is_some_and(|operand| number::compare(*operator, value, operand))
            }
            Self::Text { operator, .. } => {
                operand.is_some_and(|operand| text::compare(*operator, value, operand))
            }
            Self::ByteRange(range) => range.matches(value),
            Self::Always => true,
            Self::Pm(phrases) => phrases.matches(value, captures),
            Self::DetectSqli => libinjection::detect_sqli(&libinjection::cut_costly_words(value))
                .is_some_and(|fingerprint| {
                    if let Some(captures) = captures {
                        captures.fill_fingerprint(fingerprint);
                    }
                    true
                }),
            Self::DetectXss => {
                let found = libinjection::detect_xss(value);
                if let Some(captures) = captures.filter(|_| found) {
                    captures.fill(value, 1, |index| (index == 0).then_some((0, value.len())));
                }
                found
            }
            Self::ValidateUrlEncoding => encoding::invalid_url_encoding(value),
            Self::ValidateUtf8Encoding => encoding::invalid_utf8(value),
            Self::IpMatch(list) => list.matches(value),
        }
    }
}

/// A link's operator with its operand expanded, ready to run on each value the link inspects ([`Link::bind`]).
///
/// The operand does not depend on the value, so a link expands it once for its whole selection, where Coraza
/// expands it per value (`coraza v3.9.0:internal/operators/`: each `Evaluate` of an operator with a macro operand
/// calls `Expand`, or `expandFitting`, which skips an expansion too long to match, `macro_fit.go:17-24`): the result is
/// the same as long as nothing writes the collections in between, which holds because the evaluator writes only after
/// the selection (D57).
pub(crate) struct Bound<'link> {
    link: &'link Link,
    tables: &'link TableParts,
    operand: Option<&'link [u8]>,
    /// The sets of bytes each match of an `@rx` meets (D265); none for another operator.
    needs: &'link [ByteSet],
    folds: &'link mut Folds,
    present: &'link mut Present,
}

impl Link {
    /// Expands the operand once, for every value the link will inspect. `env` and `scratch` stay borrowed while the
    /// result is alive.
    pub(crate) fn bind<'link>(
        &'link self,
        env: &'link Env<'_>,
        scratch: &'link mut Scratch,
    ) -> Bound<'link> {
        let Scratch {
            operand,
            folds,
            present,
        } = scratch;
        Bound {
            link: self,
            tables: env.tables,
            operand: self.matcher.operand(env, operand),
            needs: match &self.matcher {
                Matcher::Rx { needs, .. } => needs,
                _ => &[],
            },
            folds,
            present,
        }
    }
}

impl Bound<'_> {
    /// The bytes `value` holds, which `key` names, read once per transaction (D265).
    pub(crate) fn present(&mut self, key: FoldKey, value: &[u8]) -> ByteSet {
        self.present.of(key, value)
    }

    /// Whether the link does not match a value because of the bytes it holds, `present`: it lacks one that every match of
    /// the `@rx` holds (D265), and no `!` turns that into a match. Then the operator need not run, and captures nothing.
    pub(crate) fn rules_out(&self, present: ByteSet) -> bool {
        !self.link.negated && self.lacks_a_need(present)
    }

    fn lacks_a_need(&self, present: ByteSet) -> bool {
        !self.needs.iter().all(|need| need.meets(present))
    }

    /// Whether the link's operator matches one inspected value, `!` applied.
    ///
    /// `ModSecurity` runs the operator once per value, and a negated operator matches the values the operator does not
    /// match (`coraza v3.9.0:internal/corazawaf/rule.go:886-896`). A target with no value runs it zero times, so
    /// a negated link does not match it; that is the evaluator's, not this function's.
    ///
    /// `captures` is used only when the link captures, and an `@rx`, `@pm` or `@detectSQLi` fills it whenever it matches, even when
    /// `!` then turns the answer into `false`: Coraza captures inside the operator, before negating, and the
    /// evaluator writes those groups too (D140).
    ///
    /// `fold` names `value` for what the `@rx` keep of it, its folded copy (D203) and the bytes it holds (D265); `None`
    /// when nothing identifies it: a value computed for the selection, a candidate of `multiMatch`.
    pub(crate) fn matches(
        &mut self,
        value: &[u8],
        fold: Option<FoldKey>,
        captures: &mut Captures,
    ) -> bool {
        let captures = self.link.capture.then_some(captures);
        // A value with no key is left to the regex.
        let lacks = !self.needs.is_empty()
            && fold.is_some_and(|key| {
                let present = self.present(key, value);
                self.lacks_a_need(present)
            });
        let found = !lacks
            && self
                .link
                .matcher
                .run(value, fold, self.tables, self.operand, self.folds, captures);
        found != self.link.negated
    }
}

#[cfg(test)]
mod tests;
