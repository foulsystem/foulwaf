// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The transaction: one request's evaluation state, and what it returns.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::deadline::Deadline;
use crate::eval::{self, Flow, PhaseSlot};
use crate::operator::atoi;
use crate::profile::RuleProfile;
use crate::program::Program;
use crate::seclang::Variable;
use crate::state::{Partial, State};

pub use crate::seclang::{RuleEngine, Severity};

/// The client a request arrived from.
#[derive(Clone, Copy, Debug)]
pub struct Connection {
    /// The client's address (`REMOTE_ADDR`).
    pub client_addr: IpAddr,
}

/// The id of the request a transaction evaluates: what `UNIQUE_ID` holds (D228).
///
/// The engine draws none: it has no clock and no randomness (D10). The id is borrowed for the life of the
/// transaction and never copied (D7).
#[derive(Clone, Copy, Debug)]
pub enum UniqueId<'request> {
    /// The id the caller knows the request by, kept byte for byte. Two requests should not share one: the CRS
    /// samples on its hash (rules 901410 and 901450), so requests with one id are all inspected or all skipped.
    Of(&'request [u8]),
    /// No id: `UNIQUE_ID` is empty, as is `Of(b"")`. The CRS then draws the same number, 39, for every request, so
    /// a `tx.sampling_percentage` under 100 inspects all of them or none. For a caller that has no request to tell
    /// apart from another: a test, a fuzz target, a conformance run.
    Absent,
}

/// The phase that produced an [`Interruption`].
///
/// Only the phases that run exist (D4); the response phases are added without breaking callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// Phase 1: request headers.
    RequestHeaders,
    /// Phase 2: request body.
    RequestBody,
    /// Phase 5: logging. A rule there can ask for an interruption, and nobody is left to enforce it: the transaction
    /// ends in the same call, so [`Verdict::interruption`] is where it shows (D58).
    Logging,
}

/// How a phase ended (D85).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "enforce Outcome::Interrupted and handle DeadlineExceeded, or read both from the Verdict"]
pub enum Outcome {
    /// The phase ran to its end and no rule has interrupted: go on to the next.
    Continue,
    /// The transaction was interrupted, in this phase or an earlier one: the interruption to enforce.
    Interrupted(Interruption),
    /// The deadline passed (D85): the phase stopped, and no later phase runs a rule. The rules that ran keep their
    /// effects, and [`Transaction::process_logging`] still returns the verdict.
    DeadlineExceeded,
}

/// The status of a deny that names none (D38, `coraza v3.9.0:internal/actions/deny.go:36-42`).
pub const DEFAULT_DENY_STATUS: u16 = 403;

/// A rule's order to stop processing the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interruption {
    /// The id of the rule that interrupted; 0 when no rule did: the body went past `SecRequestBodyLimit` under the
    /// `Reject` action, with status 413 (D59).
    pub rule_id: u32,
    /// The HTTP status the rule asks for: its `status`, or [`DEFAULT_DENY_STATUS`].
    pub status: u16,
    /// The phase the rule ran in.
    pub phase: Phase,
}

/// A rule that matched and that is logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRule {
    /// The rule's id.
    pub id: u32,
    /// The rule's `severity`, if it has one.
    pub severity: Option<Severity>,
    /// The rule's `tag`s, in order, shared with the program.
    pub tags: Arc<[Box<str>]>,
    /// The rule's `msg` with its macros expanded as they stood when the rule matched; empty when it has none. Bytes,
    /// because a macro may hold request bytes.
    pub msg: Vec<u8>,
    /// Whether `msg` is literal text: the template that gave it holds no macro, so it is the same for every request
    /// and holds none of its bytes. `false` when it has a macro or the rule has no message: a reader that does not
    /// read this field treats `msg` as request data (D219).
    pub msg_is_literal: bool,
    /// The rule's `logdata`, expanded as `msg` is; empty when `msg` is, because Coraza keeps the data of the match
    /// that gave the message (`coraza v3.9.0:internal/corazawaf/transaction.go:709-716`).
    pub log_data: Vec<u8>,
    /// What the rule matched, in the order the matches were made, the links of a chain included: `MATCHED_VARS` as
    /// the rule left it (`coraza v3.9.0:internal/corazawaf/rule.go:332-338`, `:429`). Copied when the rule matched
    /// (D150).
    pub matches: Vec<MatchedValue>,
}

/// One value a rule matched (D150).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedValue {
    /// The variable, as SecLang names it: `ARGS`, `REQUEST_HEADERS`.
    pub variable: &'static str,
    /// The key the value was at, as the request spelled it, even empty; `None` for a value with none (a scalar, a
    /// count). Every match of the verdict that holds the same bytes, as a key or as a value, points at one buffer,
    /// except that the form name of a multipart part has a buffer of its own as a key (D236, D238).
    pub key: Option<Arc<[u8]>>,
    /// The value the operator saw: after the rule's transformations.
    pub value: Arc<[u8]>,
}

/// What [`Transaction::process_logging`] returns: what the transaction decided and what it matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The interruption to enforce: the last one a rule or the body limit asked for while `SecRuleEngine` was `On`.
    /// `None` under `DetectionOnly`.
    pub interruption: Option<Interruption>,
    /// Under `DetectionOnly`, the first interruption a rule or the body limit asked for and the engine did not enforce
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:375-387`, D92 for the body limit); `None` when the engine
    /// is `On`.
    pub would_interrupt: Option<Interruption>,
    /// The rules that matched and are logged, in the order they matched: a `nolog` rule is not here, and a chain is
    /// here once, as its starter. It is the set the tests' `expect_ids` and `no_expect_ids` are read against (D52).
    pub matched_rules: Vec<MatchedRule>,
    /// `TX:blocking_inbound_anomaly_score`, which rule 949110 compares with the threshold; 0 when no rule set it.
    pub blocking_anomaly_score: u32,
    /// `TX:detection_inbound_anomaly_score`: the score of every rule that ran, whatever the blocking paranoia
    /// level; 0 when no rule set it.
    pub detection_anomaly_score: u32,
    /// The phase the deadline stopped (D85), the first if several did; the rest of the verdict is what the rules that
    /// ran before it made. `None` when the deadline did not pass, or no deadline was given.
    pub deadline_exceeded: Option<Phase>,
    /// `SecRuleEngine` at the end of the transaction, after any `ctl:ruleEngine`: a runtime that enforces its own
    /// answer, as `on_timeout: deny` does, enforces it only when this is [`RuleEngine::On`].
    pub rule_engine: RuleEngine,
}

impl Default for Verdict {
    /// A verdict with nothing matched and no deadline passed, under the engine's default mode, `SecRuleEngine On`.
    fn default() -> Self {
        Self {
            interruption: None,
            would_interrupt: None,
            matched_rules: Vec::new(),
            blocking_anomaly_score: 0,
            detection_anomaly_score: 0,
            deadline_exceeded: None,
            rule_engine: RuleEngine::On,
        }
    }
}

/// A body that could not be buffered.
#[derive(Debug, thiserror::Error)]
pub enum BodyError {
    /// The body is past the configured limit and the limit action is to reject.
    #[error("request body exceeds the configured limit")]
    LimitExceeded,
}

/// A transaction that cannot go on (D10, D40): the runtime answers its request with `error` set and drops the
/// transaction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A rule reached `initcol`, which compiles and never runs (D2).
    #[error("rule {rule_id} reached initcol, which the engine does not run")]
    InitCol {
        /// The rule that holds the action.
        rule_id: u32,
    },
    /// The program is inconsistent with itself: an id the compiler made names nothing. It is a bug, reported here in
    /// place of a panic.
    #[error("the program is inconsistent: {0}")]
    Inconsistent(&'static str),
    /// A phase was called twice, or before the phase it follows: headers, then body, then logging, each at most
    /// once (D58). `last` is the last phase that ran, `None` before the first.
    #[error("{called:?} called out of order: the last phase run is {last:?}")]
    PhaseOrder {
        /// The phase the caller asked for.
        called: Phase,
        /// The phase that ran last.
        last: Option<Phase>,
    },
}

/// One request's evaluation state, owned by one thread. Call the methods in the order of the phases.
///
/// `'program` is the [`Program`] and `'request` the request: the request line and the headers are not copied, so the
/// buffers handed to [`Transaction::request_line`] and [`Transaction::request_header`] must outlive the transaction
/// (D57). Values derived from the body are owned, because chunks arrive across calls and none outlives its call. The
/// program outlives the request (`'program: 'request`), because `TX` borrows the program's setup snapshot.
///
/// After an [`Error`] the transaction is good for nothing but to be dropped. After [`Outcome::DeadlineExceeded`] it
/// is not an error: [`Transaction::process_logging`] returns the verdict so far.
#[derive(Debug)]
pub struct Transaction<'program: 'request, 'request> {
    program: &'program Program,
    state: State<'request>,
    flow: Flow,
    /// The last phase that ran: what [`Transaction::run`] checks the order against.
    last_phase: Option<Phase>,
    /// The first phase the deadline stopped.
    deadline_exceeded: Option<Phase>,
    /// What the ops this transaction runs cost is added to, when the caller lent one (D190).
    profile: Option<&'request mut RuleProfile>,
}

impl<'program: 'request, 'request> Transaction<'program, 'request> {
    /// `profile`, when given, fits `program`.
    pub(crate) fn new(
        program: &'program Program,
        conn: Connection,
        id: UniqueId<'request>,
        deadline: Option<Instant>,
        profile: Option<&'request mut RuleProfile>,
    ) -> Self {
        let compiled = program.compiled();
        Self {
            program,
            state: State::new(
                &compiled.initial_tx,
                &conn,
                id,
                compiled.settings.argument_limit,
                compiled.settings.body,
            ),
            flow: Flow::new(compiled.settings.rule_engine, Deadline::new(deadline)),
            last_phase: None,
            deadline_exceeded: None,
            profile,
        }
    }

    /// Records the request line: method, request target as sent, and protocol (`HTTP/1.1`; empty if absent).
    pub fn request_line(
        &mut self,
        method: &'request [u8],
        uri: &'request [u8],
        proto: &'request [u8],
    ) {
        self.state.collections.request_line(method, uri, proto);
    }

    /// Records one request header, in the order received.
    pub fn request_header(&mut self, name: &'request [u8], value: &'request [u8]) {
        self.state.collections.add_header(name, value);
    }

    /// The variables, for the tests that compare them with Coraza's.
    #[cfg(test)]
    pub(crate) const fn collections(&self) -> &crate::state::Collections<'request> {
        &self.state.collections
    }

    /// Runs phase 1. The [`Outcome`] says whether a rule interrupted or the deadline passed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::PhaseOrder`] when a phase already ran, and another [`Error`] when the transaction cannot go
    /// on.
    pub fn process_request_headers(&mut self) -> Result<Outcome, Error> {
        self.run(PhaseSlot::RequestHeaders)
    }

    /// Appends a chunk to the request body, within `SecRequestBodyLimit` and its action (D59). The chunk is copied:
    /// the engine owns the body. Nothing is kept without `SecRequestBodyAccess On`, or once a rule turned the engine
    /// off.
    ///
    /// # Errors
    ///
    /// Returns [`BodyError::LimitExceeded`] when the body reached the limit and the action is `Reject`: later
    /// chunks are dropped too. With `SecRuleEngine On` the transaction is interrupted with status 413 and no rule id,
    /// and [`Transaction::process_request_body`] returns that interruption without running the phase. A transaction
    /// `ctl:ruleEngine` moved to `DetectionOnly` is not interrupted: the 413 is [`Verdict::would_interrupt`], and
    /// phase 2 runs on the bytes kept (D92). Under `SecRuleEngine DetectionOnly` the action is `ProcessPartial`, so the
    /// body is kept up to the limit and nothing is refused (D135).
    pub fn request_body_chunk(&mut self, chunk: &[u8]) -> Result<(), BodyError> {
        if self.flow.rule_engine() == RuleEngine::Off {
            return Ok(());
        }
        let partial = self.partial();
        self.state
            .collections
            .write_body(chunk, partial)
            .map_err(|_| self.reject_body())
    }

    /// `ProcessPartial` is forced while the WAF and the transaction both run `DetectionOnly`: a transaction
    /// `ctl:ruleEngine` moved out of it, or into it under `On`, keeps the action written (D135, `coraza
    /// v3.9.0:waf.go:120-133`, `internal/corazawaf/transaction.go:1188-1196`).
    fn partial(&self) -> Partial {
        let detection_only = RuleEngine::DetectionOnly;
        if self.program.compiled().settings.rule_engine == detection_only
            && self.flow.rule_engine() == detection_only
        {
            Partial::Forced
        } else {
            Partial::AsWritten
        }
    }

    /// The body reached the limit under `Reject`: 413, enforced or recorded as the engine mode says (D59, D92).
    fn reject_body(&mut self) -> BodyError {
        self.flow.reject_body();
        BodyError::LimitExceeded
    }

    /// Tells the engine that the body it got is truncated, and that the client sent `sent` bytes, at least (D35, D92):
    /// `INBOUND_DATA_ERROR` is 1. Call it only when the integration knows. What came is parsed as it stands, and a
    /// truncated body is no body error. `sent` is exact from a `Content-Length` and a lower bound for a chunked body.
    ///
    /// It does nothing when `SecRuleEngine` is `Off` or without `SecRequestBodyAccess On`: Coraza's own flag is set
    /// past the checks of those two (`coraza v3.9.0:internal/corazawaf/transaction.go:1210-1216`, `:1242`), so a body
    /// nobody reads is no body error either (D59). It does nothing either once phase 2 ran: the body was judged, and
    /// a late call would replace the interruption of a rule (D92).
    ///
    /// # Errors
    ///
    /// Returns [`BodyError::LimitExceeded`] when `sent` reaches `SecRequestBodyLimit` and the action is `Reject`, as
    /// [`Transaction::request_body_chunk`] does: 413 and no rule id, enforced or recorded as the engine mode says, and
    /// never under `SecRuleEngine DetectionOnly` (D135).
    pub fn request_body_truncated(&mut self, sent: u64) -> Result<(), BodyError> {
        let judged = !matches!(self.last_phase, None | Some(Phase::RequestHeaders));
        if judged || self.flow.rule_engine() == RuleEngine::Off {
            return Ok(());
        }
        let partial = self.partial();
        self.state
            .collections
            .mark_body_truncated(sent, partial)
            .map_err(|_| self.reject_body())
    }

    /// Runs phase 2, unless phase 1 interrupted: parses the body with the processor `REQBODY_PROCESSOR` names, then
    /// runs the rules. The [`Outcome`] says whether a rule interrupted or the deadline passed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::PhaseOrder`] unless phase 1 ran and phase 2 did not, and another [`Error`] when the
    /// transaction cannot go on.
    pub fn process_request_body(&mut self) -> Result<Outcome, Error> {
        self.run(PhaseSlot::RequestBody)
    }

    /// Ends the transaction and returns its [`Verdict`]: the decision, the matched rules and the anomaly scores.
    /// Runs phase 5 first, which runs even after an interruption (D4), and after any earlier phase: an integration
    /// that stops at an interruption skips the body. Once the deadline passed, in this phase or an earlier one, no
    /// rule of phase 5 runs and the verdict says [`Verdict::deadline_exceeded`].
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the transaction cannot go on.
    pub fn process_logging(mut self) -> Result<Verdict, Error> {
        let _ = self.run(PhaseSlot::Logging)?; // in the Verdict
        // Reporting only, and the one place the engine names a CRS variable (D58): a score that is absent, negative
        // or not a number reports as 0, one past `u32::MAX` as `u32::MAX`.
        let score = |key: &[u8]| {
            let value = self.state.collections.first_value(Variable::Tx, Some(key));
            match value.as_deref().map(atoi) {
                Some(Ok(score)) if score > 0 => u32::try_from(score).unwrap_or(u32::MAX),
                _ => 0,
            }
        };
        let blocking_anomaly_score = score(b"blocking_inbound_anomaly_score");
        let detection_anomaly_score = score(b"detection_inbound_anomaly_score");
        Ok(Verdict {
            interruption: self.flow.interruption(),
            would_interrupt: self.flow.would_interrupt(),
            matched_rules: self.state.take_matched_rules(),
            blocking_anomaly_score,
            detection_anomaly_score,
            deadline_exceeded: self.deadline_exceeded,
            rule_engine: self.flow.rule_engine(),
        })
    }

    /// Runs a phase, unless a rule turned the engine off: each of Coraza's `Process*` returns before it evaluates
    /// when `IsRuleEngineOff` (`coraza v3.9.0:internal/corazawaf/transaction.go:1139`, `:1356`, `:1733`).
    ///
    /// A call out of order is an error (D58). Coraza skips it silently on `lastPhase` (`transaction.go:1143-1147` for
    /// phase 1, `:1364-1376` for phase 2, set at `rulegroup.go:194`); an integration that calls twice or too early
    /// has a bug, and the engine surfaces it instead of masking it.
    fn run(&mut self, phase: PhaseSlot) -> Result<Outcome, Error> {
        let called = phase.phase();
        let in_order = matches!(
            (called, self.last_phase),
            (Phase::RequestHeaders, None)
                | (Phase::RequestBody, Some(Phase::RequestHeaders))
                | (Phase::Logging, _)
        );
        if !in_order {
            return Err(Error::PhaseOrder {
                called,
                last: self.last_phase,
            });
        }
        self.last_phase = Some(called);
        let outcome = self.evaluate(phase)?;
        if outcome == Outcome::DeadlineExceeded {
            self.deadline_exceeded.get_or_insert(called);
        }
        Ok(outcome)
    }

    /// The body of [`Self::run`] once the order is checked: the body processor, then the rules of the phase.
    fn evaluate(&mut self, phase: PhaseSlot) -> Result<Outcome, Error> {
        if self.flow.rule_engine() == RuleEngine::Off {
            return Ok(self.flow.outcome());
        }
        if phase == PhaseSlot::RequestHeaders {
            self.state.collections.end_headers();
        }
        if phase == PhaseSlot::RequestBody && self.flow.interruption().is_none() {
            // The clock is read before the parse, which can take as long as a phase of rules: the deadline may have
            // passed in the last operation of phase 1, or before phase 2 began.
            if self.flow.deadline().check() {
                return Ok(Outcome::DeadlineExceeded);
            }
            self.state.collections.process_body(self.flow.deadline());
            if self.flow.deadline().passed() {
                return Ok(Outcome::DeadlineExceeded);
            }
        }
        let compiled = self.program.compiled();
        match self.profile.as_deref_mut() {
            // Monomorphised apart: an unprofiled transaction runs the loop it ran before profiles existed.
            None => eval::run_phase(compiled, phase, &mut self.state, &mut self.flow, &mut ()),
            Some(profile) => eval::run_phase(
                compiled,
                phase,
                &mut self.state,
                &mut self.flow,
                &mut profile.stopwatch(phase),
            ),
        }
    }
}
