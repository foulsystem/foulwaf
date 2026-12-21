//! The state of one transaction: the values of every variable, the `TX` collection, the transform cache and the
//! rules matched so far (D7, D51).
//!
//! The state borrows the request buffer (`'a`): a value is a `&[u8]` into what the integration sent, and a copy is
//! made only where a value is not that text (the request line, a decoded path, a decoded argument that held a `%` or
//! a `+`, a number). It is single-threaded and has no locks (D10).
//!
//! M0.6 builds the store and its two ends: [`Collections::request_line`], [`Collections::add_header`] and the
//! other fill methods write it, [`Collections::select`] reads it by a compiled [`Target`](crate::compile::ir::Target).
//! The evaluator (M0.8) drives both; nothing here knows a rule.
//!
//! # Layout
//!
//! - [`entries`]: [`Entries`], the ordered keyed list behind `ARGS_GET`, `REQUEST_HEADERS`, ..., and the value
//!   identities the transform cache keys on.
//! - [`matched`]: the matches behind `MATCHED_VARS`.
//! - [`target`]: the request target and the query string, as Go and Coraza parse them.
//! - [`tx`]: the `TX` collection.
//! - `request`: the fill methods.
//! - `select`: target resolution.
//!
//! # Absent collections
//!
//! A variable the engine cannot fill yet resolves to no value (a collection) or to one empty value (a scalar), never
//! to an error: `FILES`, `FILES_NAMES` and `MULTIPART_PART_HEADERS` wait for the body processors (M2);
//! `RESPONSE_HEADERS`, `RESPONSE_BODY` and `RESPONSE_STATUS` are never filled, because phases 3 and 4 never run
//! (D4, D53). The tests named `todo_*` in `tests.rs` pin that, and the milestone that fills a variable flips its test.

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
use self::entries::{Entries, Ids, Stored};
use self::matched::MatchedVars;
use self::tx::{NotANumber, Tx};
use crate::compile::{BodyConfig, Snapshot};
use crate::operator::MacroSource;
use crate::seclang::Variable;
use crate::transaction::{Connection, MatchedRule};
use crate::transform::TransformCache;

/// What one transaction holds. The cache is a field of its own, next to the collections, so that the evaluator can
/// hold values it selected (borrowing the collections) while it transforms them (borrowing the cache).
#[derive(Debug)]
pub(crate) struct State<'a> {
    pub(crate) collections: Collections<'a>,
    pub(crate) cache: TransformCache,
    matched_rules: Vec<MatchedRule>,
}

impl<'a> State<'a> {
    /// A transaction before its request: `TX` is a copy of `snapshot` (the setup of D54), the scalars have their
    /// defaults, and `REMOTE_ADDR` is the client's.
    ///
    /// `argument_limit` is `SecArgumentsLimit`, which is 1000 when the configuration does not set it
    /// (`coraza 4e7f9751:internal/corazawaf/waf.go:377`); `body` is what the `SecRequestBody*` directives say.
    pub(crate) fn new(
        snapshot: &'a Snapshot,
        connection: &Connection,
        argument_limit: NonZeroUsize,
        body: BodyConfig,
    ) -> Self {
        let mut collections = Collections::new(snapshot, connection, argument_limit);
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
pub(crate) struct Collections<'a> {
    ids: Ids,
    /// The variables with one value. A variable that is not here has one empty value.
    scalars: Vec<(Variable, Stored<'a>)>,
    args_get: Entries<'a>,
    /// Filled by the body processors; empty for a body none of them reads.
    args_post: Entries<'a>,
    /// `XML:/*` and `XML://@*`, filled by the `xml` body processor ([`xml`]); the keys are those two selectors.
    xml: Entries<'a>,
    /// `FILES`, `FILES_NAMES` and `MULTIPART_PART_HEADERS`, filled by the `multipart` body processor
    /// ([`multipart`]). The keys of the first two are empty; those of the third are the part's form name.
    files: Entries<'a>,
    files_names: Entries<'a>,
    part_headers: Entries<'a>,
    body: Body,
    headers: Entries<'a>,
    cookies: Entries<'a>,
    /// `MATCHED_VARS`: the entries are copies, because a matched value may be a transformed one.
    matched_vars: MatchedVars,
    tx: Tx<'a>,
    argument_limit: NonZeroUsize,
    /// Set by the first `Content-Type` header: a later one does not choose the body processor.
    content_type_seen: bool,
}

/// Room for every scalar a transaction sets, so that `scalars` is allocated once: eight from the start, eight from
/// the request line, `MATCHED_VAR` and `MATCHED_VAR_NAME`, and five from the body. Were a writer added, the vector would
/// only grow.
const SCALARS: usize = 23;

impl<'a> Collections<'a> {
    fn new(snapshot: &'a Snapshot, connection: &Connection, argument_limit: NonZeroUsize) -> Self {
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
            body: Body::new(BodyConfig::default()),
            headers: Entries::default(),
            cookies: Entries::default(),
            matched_vars: MatchedVars::default(),
            tx,
            argument_limit,
            content_type_seen: false,
        };
        // `waf.go:289-302`: these are "0" before anything happens; the other scalars are "". Coraza also starts
        // `URLENCODED_ERROR`, `FULL_REQUEST_LENGTH`, `MULTIPART_DATA_AFTER`, `OUTBOUND_DATA_ERROR`,
        // `REQBODY_PROCESSOR_ERROR`, `DURATION` and `HIGHEST_SEVERITY` at a value, and `UNIQUE_ID` at the id (`:303`); none
        // is in the profile (D2), so none is here.
        for variable in [
            Variable::ArgumentsLimitReached,
            Variable::FilesCombinedSize,
            Variable::MultipartDuplicatePartHeader,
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
        collections
    }

    fn set_scalar(&mut self, variable: Variable, value: Cow<'a, [u8]>) {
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

    fn scalar(&self, variable: Variable) -> Option<&Stored<'a>> {
        self.scalars
            .iter()
            .find(|(known, _)| *known == variable)
            .map(|(_, stored)| stored)
    }

    /// `setvar:tx.key=value`: `TX` holds bytes, as Coraza's strings do (D57).
    pub(crate) fn tx_set(&mut self, key: &[u8], value: Cow<'a, [u8]>) {
        self.tx.set(&mut self.ids, key, value);
    }

    /// [`Collections::tx_set`] with a key of the program, which outlives the transaction: `TX` borrows it.
    pub(crate) fn tx_set_lasting(&mut self, key: &'a [u8], value: Cow<'a, [u8]>) {
        self.tx.set_lasting(&mut self.ids, key, value);
    }

    /// `setvar:tx.key=+operand`.
    pub(crate) fn tx_add(&mut self, key: &[u8], operand: i64) -> Result<(), NotANumber> {
        self.tx.add(&mut self.ids, key, operand)
    }

    /// `setvar:tx.key=-operand`.
    pub(crate) fn tx_subtract(&mut self, key: &[u8], operand: i64) -> Result<(), NotANumber> {
        self.tx.subtract(&mut self.ids, key, operand)
    }

    /// `setvar:!tx.key`.
    pub(crate) fn tx_remove(&mut self, key: &[u8]) {
        self.tx.remove(key);
    }

    /// `TX:index` is a capture of the operator that just matched (`@rx`: index 0 to 8, D56).
    ///
    /// `value` is **owned**: the evaluator copies the group out of the selection when the operator matches (a
    /// `Selected` borrows the collections, and this takes `&mut self`; see the contract on
    /// [`Selected`](select::Selected), D57), then calls this after the selection is dropped.
    pub(crate) fn set_capture(&mut self, index: u8, value: Vec<u8>) {
        self.tx.capture(&mut self.ids, index, value);
    }

    /// `TX:0` to `TX:9` are empty again.
    ///
    /// Test-only, because Coraza never does it while it runs: `resetCaptures` (`coraza
    /// 4e7f9751:internal/corazawaf/transaction.go:477-486`) has one caller, `transaction_test.go:1064`. Per rule,
    /// Coraza only sets `tx.Capture = r.Capture` (`rule.go:192`), so `TX:1` from an earlier rule persists, and so
    /// does it here (D57).
    #[cfg(test)]
    pub(crate) fn reset_captures(&mut self) {
        self.tx.reset_captures(&mut self.ids);
    }

    /// The name a match of `variable` at `key` records ([`Collections::record_match`]): `NAME`, or `NAME:key` for a
    /// variable with a key, with the key as the request spelled it.
    pub(crate) fn matched_name(variable: Variable, key: &[u8]) -> Vec<u8> {
        let prefix = variable.name().as_bytes();
        if key.is_empty() {
            return prefix.to_vec();
        }
        let mut name = Vec::with_capacity(prefix.len().saturating_add(1).saturating_add(key.len()));
        name.extend_from_slice(prefix);
        name.push(b':');
        name.extend_from_slice(key);
        name
    }

    /// Records a match for `MATCHED_VAR`, `MATCHED_VAR_NAME` and `MATCHED_VARS`
    /// (`coraza 4e7f9751:internal/corazawaf/transaction.go:555-573`, `matchVariable`).
    ///
    /// `name` is [`Collections::matched_name`]'s. The value is the one the operator matched: a transformed value if a
    /// `t:` changed it, so the evaluator copied it. `MATCHED_VARS` keeps both; `MATCHED_VAR` and `MATCHED_VAR_NAME` copy
    /// them into the buffers of the previous match (D51).
    pub(crate) fn record_match(&mut self, name: Vec<u8>, value: Vec<u8>) {
        self.copy_to_scalar(Variable::MatchedVar, &value);
        self.copy_to_scalar(Variable::MatchedVarName, &name);
        self.matched_vars.push(&mut self.ids, name, value);
    }

    /// Sets `variable` to a copy of `value`, made in the buffer of its current value when that one is owned.
    fn copy_to_scalar(&mut self, variable: Variable, value: &[u8]) {
        match self
            .scalars
            .iter_mut()
            .find(|(known, _)| *known == variable)
        {
            Some((_, stored)) => {
                let buffer = stored.value.to_mut();
                buffer.clear();
                buffer.extend_from_slice(value);
                stored.id = self.ids.next();
            }
            None => self.set_scalar(variable, Cow::Owned(value.to_vec())),
        }
    }

    /// Empties `MATCHED_VARS`: Coraza does it once before each rule, when the previous one left something
    /// (`rulegroup.go:281-282`), not before each link of a chain. `MATCHED_VAR` and `MATCHED_VAR_NAME` stay.
    pub(crate) fn reset_matched_vars(&mut self) {
        self.matched_vars.clear();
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
