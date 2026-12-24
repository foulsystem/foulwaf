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
pub mod libinjection;
mod number;
mod pm;
mod rx;
mod text;

pub(crate) use byte_range::ByteRange;
pub(crate) use captures::Captures;
pub(crate) use expand::{MacroSource, expand, literal};
pub(crate) use fold::{FoldKey, Folds};
pub(crate) use number::{atoi, relative_change};
pub(crate) use pm::PhraseSet;

use crate::compile::TableParts;
use crate::compile::ir::{Link, Matcher};

/// What an evaluation reads besides the value: the interned operands and the transaction behind `%{...}`.
///
/// `macros` is a shared borrow of the collections (D57), so an `Env` is built per link, after the selection and before
/// the writes the match calls for, and dropped before them; see [`Selected`](crate::state::select::Selected).
pub(crate) struct Env<'a> {
    /// The program's tables: `Matcher` holds ids into them.
    pub(crate) tables: &'a TableParts,
    pub(crate) macros: &'a dyn MacroSource,
}

/// The scratch space an evaluation expands operands into and folds values into; keep one per transaction and it
/// stops allocating (D51).
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    /// The operand of `@eq`, `@streq` and the like, macros expanded.
    operand: Vec<u8>,
    /// The folded copies of the values `@rx` reads as characters (D203).
    folds: Folds,
}

impl Matcher {
    /// Whether the operator matches `value`, the value as the link's transformations left it.
    ///
    /// This expands the operand on each call; a link that inspects several values binds once instead
    /// ([`Link::bind`]).
    ///
    /// With `captures`, an `@rx` or `@pm` that matches fills them and one that does not clears them, and a
    /// `@detectSQLi` that matches fills `TX:0` with the fingerprint; the other operators leave them alone. The result is the operator's own: `!` is not applied here, see [`Bound::matches`].
    ///
    /// An operator of M1 not built yet ([`Matcher::Deferred`]) matches nothing. So does an id the tables do not
    /// hold, which the compiler never produces.
    #[cfg(test)]
    pub(crate) fn evaluate<'v>(
        &self,
        value: &'v [u8],
        env: &Env<'_>,
        scratch: &mut Scratch,
        captures: Option<&mut Captures<'v>>,
    ) -> bool {
        let Scratch { operand, folds } = scratch;
        let operand = self.operand(env, operand);
        self.run(value, None, env.tables, operand, folds, captures)
    }

    /// The operand of `@eq`, `@streq` and the like, macros expanded; `None` for the operators with none, and for an
    /// id the tables do not hold.
    fn operand<'o>(&self, env: &'o Env<'_>, buffer: &'o mut Vec<u8>) -> Option<&'o [u8]> {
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
            | Self::Deferred => None,
        }
    }

    /// `fold` names `value` for the fold cache: `None` when nothing identifies it.
    fn run<'v>(
        &self,
        value: &'v [u8],
        fold: Option<FoldKey>,
        tables: &TableParts,
        operand: Option<&[u8]>,
        folds: &mut Folds,
        captures: Option<&mut Captures<'v>>,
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
            Self::Deferred => false,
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
pub(crate) struct Bound<'o> {
    link: &'o Link,
    tables: &'o TableParts,
    operand: Option<&'o [u8]>,
    folds: &'o mut Folds,
}

impl Link {
    /// Expands the operand once, for every value the link will inspect. `env` and `scratch` stay borrowed while the
    /// result is alive.
    pub(crate) fn bind<'o>(&'o self, env: &'o Env<'_>, scratch: &'o mut Scratch) -> Bound<'o> {
        let Scratch { operand, folds } = scratch;
        Bound {
            link: self,
            tables: env.tables,
            operand: self.matcher.operand(env, operand),
            folds,
        }
    }
}

impl Bound<'_> {
    /// Whether the link's operator matches one inspected value, `!` applied.
    ///
    /// `ModSecurity` runs the operator once per value, and a negated operator matches the values the operator does not
    /// match (`coraza v3.9.0:internal/corazawaf/rule.go:886-896`). A target with no value runs it zero times, so
    /// a negated link does not match it; that is the evaluator's, not this function's.
    ///
    /// `captures` is used only when the link captures, and an `@rx`, `@pm` or `@detectSQLi` fills it whenever it matches, even when
    /// `!` then turns the answer into `false`: Coraza captures inside the operator, before negating, and the
    /// evaluator writes those groups too (D140). They borrow `value`, so the evaluator copies what it needs before the
    /// next value (see [`Captures`]).
    ///
    /// An operator not implemented yet ([`Matcher::Deferred`]) never matches, `!` or not: a negated one that matched
    /// everything would fire every rule the profile guards with it before the operator exists to say otherwise.
    ///
    /// `fold` names `value` for the fold cache of an `@rx` that reads characters (D203); `None` when nothing
    /// identifies it: a value computed for the selection, a candidate of `multiMatch`.
    pub(crate) fn matches<'v>(
        &mut self,
        value: &'v [u8],
        fold: Option<FoldKey>,
        captures: &mut Captures<'v>,
    ) -> bool {
        if matches!(self.link.matcher, Matcher::Deferred) {
            return false;
        }
        let captures = self.link.capture.then_some(captures);
        self.link
            .matcher
            .run(value, fold, self.tables, self.operand, self.folds, captures)
            != self.link.negated
    }
}

#[cfg(test)]
mod tests;
