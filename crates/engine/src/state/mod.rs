// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state of one transaction: the values of every variable, the `TX` collection, the transform cache and the
//! rules matched so far (D7, D51).
//!
//! The state borrows the request buffer (`'request`): a value is a `&[u8]` into what the integration sent, and a copy
//! is made only where a value is not that text (the request line, a decoded path, a decoded argument that held a `%` or
//! a `+`, a number). It is single-threaded and has no locks (D10).
//!
//! The store has two ends: [`Collections::request_line`], [`Collections::add_header`] and the other fill methods
//! write it, [`Collections::select`] reads it by a compiled [`Target`](crate::compile::ir::Target). The evaluator
//! drives both; nothing here knows a rule.
//!
//! # Layout
//!
//! - [`entries`]: [`Entries`], the ordered keyed list behind `ARGS_GET`, `REQUEST_HEADERS`, ..., and the value
//!   identities the transform cache keys on.
//! - [`matched`]: the matches behind `MATCHED_VARS`, `MATCHED_VAR` and `MATCHED_VAR_NAME`.
//! - [`target`]: the request target and the query string, as Go and Coraza parse them.
//! - [`tx`]: the `TX` collection.
//! - `request`: the fill methods.
//! - `select`: target resolution.
//!
//! # Absent collections
//!
//! A variable the engine does not fill resolves to no value (a collection) or to one empty value (a scalar), never
//! to an error: `RESPONSE_HEADERS`, `RESPONSE_BODY` and `RESPONSE_STATUS` are never filled, because phases 3 and 4
//! never run (D4, D53). The tests named `todo_*` in `tests.rs` pin that. `UNIQUE_ID` is empty when the caller gives
//! no id (D228).

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod body;
pub(crate) mod entries;
pub(crate) mod gostr;
mod json;
pub(crate) mod matched;
mod multipart;
mod request;
pub(crate) mod select;
mod target;
pub(crate) mod tx;
mod xml;

use std::borrow::Cow;
use std::num::NonZeroUsize;

use self::body::Body;
pub(crate) use self::body::Partial;
use self::entries::{Entries, Ids, Stored};
use self::matched::{Kept, MatchedVars};
use self::tx::Tx;
use crate::compile::{BodyConfig, Snapshot};
use crate::operator::MacroSource;
use crate::seclang::Variable;
use crate::transaction::{Connection, MatchedRule, MatchedValue, UniqueId};
use crate::transform::TransformCache;

/// What one transaction holds. The cache is a field of its own, next to the collections, so that the evaluator can
/// hold values it selected (borrowing the collections) while it transforms them (borrowing the cache).
#[derive(Debug)]
pub(crate) struct State<'request> {
    pub(crate) collections: Collections<'request>,
    pub(crate) cache: TransformCache,
    matched_rules: Vec<MatchedRule>,
}

impl<'request> State<'request> {
    /// A transaction before its request: `TX` is a copy of `snapshot` (the setup of D54), the scalars have their
    /// defaults, `REMOTE_ADDR` is the client's and `UNIQUE_ID` is `id` (D228).
    ///
    /// `argument_limit` is `SecArgumentsLimit`, which is 1000 when the configuration does not set it
    /// (`coraza v3.9.0:internal/corazawaf/waf.go:386`); `body` is what the `SecRequestBody*` directives say.
    pub(crate) fn new(
        snapshot: &'request Snapshot,
        connection: &Connection,
        id: UniqueId<'request>,
        argument_limit: NonZeroUsize,
        body: BodyConfig,
    ) -> Self {
        let mut collections = Collections::new(snapshot, connection, id, argument_limit);
        collections.body = Body::new(body);
        Self {
            collections,
            cache: TransformCache::default(),
            matched_rules: Vec::new(),
        }
    }

    /// Records that a rule matched, in the order the verdict lists them.
    pub(crate) fn push_matched_rule(&mut self, rule: MatchedRule) {
        self.matched_rules.push(rule);
    }

    /// The rules matched, handed to the verdict.
    pub(crate) fn take_matched_rules(&mut self) -> Vec<MatchedRule> {
        std::mem::take(&mut self.matched_rules)
    }
}

/// The values of every variable.
#[derive(Debug)]
pub(crate) struct Collections<'request> {
    ids: Ids,
    /// The variables with one value. A variable that is not here has one empty value.
    scalars: Vec<(Variable, Stored<'request>)>,
    args_get: Entries<'request>,
    /// Filled by the body processors; empty for a body none of them reads.
    args_post: Entries<'request>,
    /// `XML:/*` and `XML://@*`, filled by the `xml` body processor ([`xml`]); the keys are those two selectors.
    xml: Entries<'request>,
    /// `FILES`, `FILES_NAMES`, `MULTIPART_PART_HEADERS` and `MULTIPART_FILENAME_CHARSET`, filled by the `multipart`
    /// body processor ([`multipart`]). The keys of the first two are empty; those of the others are the part's form
    /// name.
    files: Entries<'request>,
    files_names: Entries<'request>,
    part_headers: Entries<'request>,
    filename_charsets: Entries<'request>,
    body: Body,
    headers: Entries<'request>,
    /// For each header name sent on more than one line, its values joined: what `REQUEST_HEADERS` also gives
    /// ([`Collections::end_headers`]).
    headers_joined: Entries<'request>,
    cookies: Entries<'request>,
    /// `MATCHED_VARS`, whose last match is `MATCHED_VAR` and `MATCHED_VAR_NAME`.
    matched_vars: MatchedVars<'request>,
    /// What the verdict holds of the matches of the logged rules so far.
    kept: Kept,
    tx: Tx<'request>,
    argument_limit: NonZeroUsize,
    /// Set by the first `Content-Type` header: a later one does not choose the body processor.
    content_type_seen: bool,
}

/// Room for every scalar a transaction sets, so that `scalars` is allocated once: ten from the start, eight from
/// the request line and five from the body. Were a writer added, the vector would only grow.
const SCALARS: usize = 23;

impl<'request> Collections<'request> {
    fn new(
        snapshot: &'request Snapshot,
        connection: &Connection,
        id: UniqueId<'request>,
        argument_limit: NonZeroUsize,
    ) -> Self {
        let mut ids = Ids::default();
        let tx = Tx::new(snapshot, &mut ids);
        let mut collections = Self {
            ids,
            scalars: Vec::with_capacity(SCALARS),
            args_get: Entries::default(),
            args_post: Entries::default(),
            xml: Entries::default(),
            files: Entries::default(),
            files_names: Entries::default(),
            part_headers: Entries::default(),
            filename_charsets: Entries::default(),
            body: Body::new(BodyConfig::default()),
            headers: Entries::default(),
            headers_joined: Entries::default(),
            cookies: Entries::default(),
            matched_vars: MatchedVars::default(),
            kept: Kept::default(),
            tx,
            argument_limit,
            content_type_seen: false,
        };
        // `waf.go:289-302`: these are "0" before anything happens; the other scalars are "". Coraza also starts
        // `URLENCODED_ERROR`, `FULL_REQUEST_LENGTH`, `MULTIPART_DATA_AFTER`, `OUTBOUND_DATA_ERROR`,
        // `REQBODY_PROCESSOR_ERROR`, `DURATION` and `HIGHEST_SEVERITY` at a value; none is in the profile (D2), so
        // none is here.
        for variable in [
            Variable::ArgumentsLimitReached,
            Variable::FilesCombinedSize,
            Variable::MultipartDuplicatePartHeader,
            Variable::MultipartFileLimitExceeded,
            Variable::MultipartInvalidQuoting,
            Variable::ReqbodyError,
            Variable::RequestBodyLength,
            Variable::UriParseError,
        ] {
            collections.set_scalar(variable, Cow::Borrowed(b"0"));
        }
        collections.set_scalar(
            Variable::RemoteAddr,
            Cow::Owned(connection.client_addr.to_string().into_bytes()),
        );
        // `coraza v3.9.0:internal/corazawaf/waf.go:309`: `UNIQUE_ID` is the transaction's id. Here the caller gives it
        // (D228), and it is borrowed.
        if let UniqueId::Of(id) = id {
            collections.set_scalar(Variable::UniqueId, Cow::Borrowed(id));
        }
        collections
    }

    fn set_scalar(&mut self, variable: Variable, value: Cow<'request, [u8]>) {
        let stored = Stored {
            value,
            id: self.ids.next(),
        };
        match self
            .scalars
            .iter_mut()
            .find(|(known, _)| *known == variable)
        {
            Some((_, slot)) => *slot = stored,
            None => self.scalars.push((variable, stored)),
        }
    }

    fn scalar(&self, variable: Variable) -> Option<&Stored<'request>> {
        self.scalars
            .iter()
            .find(|(known, _)| *known == variable)
            .map(|(_, stored)| stored)
    }

    /// `setvar:tx.key=value`: `TX` holds bytes, as Coraza's strings do (D57).
    pub(crate) fn tx_set(&mut self, key: &[u8], value: Cow<'request, [u8]>) {
        self.tx.set(&mut self.ids, key, value);
    }

    /// [`Collections::tx_set`] with a key of the program, which outlives the transaction: `TX` borrows it.
    pub(crate) fn tx_set_lasting(&mut self, key: &'request [u8], value: Cow<'request, [u8]>) {
        self.tx.set_lasting(&mut self.ids, key, value);
    }

    /// `setvar:tx.key=+operand` or `=-operand`.
    pub(crate) fn tx_change(&mut self, key: &[u8], operand: &[u8], subtracts: bool) {
        self.tx.change(&mut self.ids, key, operand, subtracts);
    }

    /// `setvar:!tx.key`.
    pub(crate) fn tx_remove(&mut self, key: &[u8]) {
        self.tx.remove(key);
    }

    /// `TX:index` is a capture of the operator that just matched (`@rx`: index 0 to 9, D56).
    ///
    /// `value` is **owned**: the evaluator copies the group out of the selection when the operator matches (a
    /// `Selected` borrows the collections, and this takes `&mut self`; see the contract on
    /// [`Selected`](select::Selected), D57), then calls this after the selection is dropped.
    pub(crate) fn set_capture(&mut self, index: u8, value: Vec<u8>) {
        self.tx.capture(&mut self.ids, index, value);
    }

    /// Records a match for `MATCHED_VAR`, `MATCHED_VAR_NAME` and `MATCHED_VARS`
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:627-659`, `matchVariable`).
    ///
    /// `key` is the key `variable` matched at, as the request spelled it, even empty; `None` for a value with none (a
    /// scalar, a count). The value is the one the operator matched. Each borrows the request's or the program's bytes
    /// when the evaluator did not copy it (D120); a key many entries share is a pointer (D143). `MATCHED_VARS` keeps them, and `MATCHED_VAR` and `MATCHED_VAR_NAME`
    /// read its last match.
    pub(crate) fn record_match(
        &mut self,
        variable: Variable,
        key: Option<matched::Key<'request>>,
        value: Cow<'request, [u8]>,
    ) {
        self.matched_vars.push(&mut self.ids, variable, key, value);
    }

    /// Empties `MATCHED_VARS`: Coraza does it once before each rule, when the previous one left something
    /// (`coraza v3.9.0:internal/corazawaf/rulegroup.go:323-324`), not before each link of a chain. `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME` stay.
    pub(crate) fn reset_matched_vars(&mut self) {
        self.matched_vars.clear();
    }

    /// `MATCHED_VARS`, in the order the matches were made: what a logged rule keeps (D150).
    pub(crate) fn matched_values(&mut self) -> Vec<MatchedValue> {
        let kept = &mut self.kept;
        self.matched_vars
            .iter()
            .map(|found| found.snapshot(kept))
            .collect()
    }
}

impl MacroSource for Collections<'_> {
    fn append(&self, variable: Variable, key: Option<&str>, out: &mut Vec<u8>) {
        if let Some(value) = self.first_value(variable, key.map(str::as_bytes)) {
            out.extend_from_slice(&value);
        }
    }
}

#[cfg(test)]
mod tests;
