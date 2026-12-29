// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Running a test through the engine and comparing the outcome with its expectations (D21, D52).
//!
//! A test is independent of every other: [`run_test`] takes a shared [`Program`] and one test, so a later change can
//! spread the tests over threads without touching this module.

use foulwaf_engine::{
    BodyError, Connection, Error, Program, RuleProfile, Transaction, UniqueId, Verdict,
};
use regex::Regex;
use std::net::{IpAddr, Ipv4Addr};

use crate::corpus::TestRef;
use crate::log;
use crate::overrides::Overrides;
use crate::request::{self, BuildError, RawRequest};
use crate::schema::{Output, Stage};

/// A client the tests do not tell apart.
const CLIENT: Connection = Connection {
    client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

/// Why a test failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The request of the stage cannot be built.
    #[error(transparent)]
    Request(#[from] BuildError),
    /// The engine refused the body.
    #[error(transparent)]
    Body(#[from] BodyError),
    /// The engine failed the transaction (D40): a rule the profile cannot run, or a state it should not reach.
    #[error("the engine failed the transaction: {0}")]
    Engine(#[from] Error),
    /// A rule in `expect_ids` did not match.
    #[error("rule {0} did not match")]
    Missing(u32),
    /// A rule in `no_expect_ids` matched.
    #[error("rule {0} matched")]
    Forbidden(u32),
    /// No line of the log matches a `match_regex` (D217).
    #[error("no line of the log matches /{0}/")]
    LogMissing(String),
    /// A line of the log matches a `no_match_regex` (D217).
    #[error("/{regex}/ matches the log line {line:?}")]
    LogUnwanted {
        /// The `no_match_regex`.
        regex: String,
        /// The line it matches.
        line: String,
    },
    /// A `match_regex` or `no_match_regex` is not a regex of the `regex` crate (D217).
    #[error("not a regex: {0}")]
    Regex(#[from] regex::Error),
    /// `expect_error`: the request must fail at the transport, which there is no transport to do. The skip list
    /// covers the tests that expect it, or judges them on CRS's expectation without it ([`Expectation::Crs`]).
    #[error("expects a transport error, which the runner cannot produce")]
    ExpectError,
}

/// What running a test came to.
#[derive(Debug)]
pub enum Outcome {
    /// Every checked expectation held, and a stage expected rules (`expect_ids`) or log text (`match_regex`): the
    /// engine matched each rule and wrote each text.
    Confirmed,
    /// Every checked expectation held, and all of them were absences (`no_expect_ids`, `no_match_regex`): an engine
    /// that matches nothing passes too, so this says nothing about what the engine matches (D52).
    Vacuous,
    /// An expectation did not hold.
    Fail(Failure),
    /// Nothing the runner can compare was expected: the stages hold only a `status` (D52 leaves its comparison to
    /// M0.8).
    Pending,
}

/// Whose expectations a test is judged on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expectation {
    /// Coraza's: the output of the override that names the stage, if one does, else the stage's own (D52).
    Coraza,
    /// CRS's: the stage's own output, every override ignored, and its `expect_error` too, a transport assertion with
    /// no transport in process; the stage is judged on its log expectations (D116).
    Crs,
}

/// The result of a test.
#[derive(Debug)]
pub struct TestResult {
    /// What happened.
    pub outcome: Outcome,
    /// Whether a `status` expectation was not compared.
    pub status_unchecked: bool,
    /// Whether an override replaced the output of a stage (see [`Overrides`]).
    pub overridden: bool,
}

/// The expectations of a stage, in the runner's terms.
///
/// The regexes are run on the lines [`log::render`] writes (D217), as go-ftw runs them on the lines the stage left in
/// the log: each line alone, anywhere in it (`go-ftw v2.8.0:waflog/read.go:152-165`, `runner/check_logs.go:37-45`).
#[derive(Debug, Default)]
struct Expectations<'output> {
    expect_ids: &'output [u32],
    no_expect_ids: &'output [u32],
    match_regex: Option<&'output str>,
    no_match_regex: Option<&'output str>,
    status: Option<u16>,
    expect_error: bool,
}

impl<'output> Expectations<'output> {
    fn of(output: &'output Output) -> Self {
        let mut e = Self {
            status: output.status,
            expect_error: output.expect_error == Some(true),
            ..Self::default()
        };
        if let Some(log) = &output.log {
            e.expect_ids = log.expect_ids.as_deref().unwrap_or_default();
            e.no_expect_ids = log.no_expect_ids.as_deref().unwrap_or_default();
            e.match_regex = log.match_regex.as_deref();
            e.no_match_regex = log.no_match_regex.as_deref();
        }
        e
    }

    /// Whether anything the runner can compare is expected.
    fn checks_something(&self) -> bool {
        !self.expect_ids.is_empty()
            || !self.no_expect_ids.is_empty()
            || self.match_regex.is_some()
            || self.no_match_regex.is_some()
    }

    /// Whether the stage expects rules or log text, so that an engine that matches nothing fails it.
    fn expects_a_match(&self) -> bool {
        !self.expect_ids.is_empty() || self.match_regex.is_some()
    }
}

/// What the engine reported for a stage's request: the ids of the rules it would log (D52), and their log lines.
#[derive(Debug)]
struct Observed {
    matched: Vec<u32>,
    log: Vec<String>,
}

/// Runs one test: each stage is a request through a fresh transaction, judged on `expectation`: the stage's own
/// output, or under [`Expectation::Coraza`] the one `overrides` replaces it with.
#[must_use]
pub fn run_test(
    program: &Program,
    test: TestRef<'_>,
    overrides: &Overrides,
    expectation: Expectation,
) -> TestResult {
    let id = test.id();
    let mut result = TestResult {
        outcome: Outcome::Pending,
        status_unchecked: false,
        overridden: false,
    };
    let mut checked = false;
    let mut confirmed = false;
    for (index, stage) in test.test.stages.iter().enumerate() {
        let replacement = match expectation {
            Expectation::Coraza => overrides.output(id, index),
            Expectation::Crs => None,
        };
        result.overridden |= replacement.is_some();
        let mut expectations = Expectations::of(replacement.unwrap_or(&stage.output));
        if expectation == Expectation::Crs {
            expectations.expect_error = false;
        }
        result.status_unchecked |= expectations.status.is_some();
        if let Some(failure) = judge(program, stage, &expectations) {
            result.outcome = Outcome::Fail(failure);
            return result;
        }
        checked |= expectations.checks_something();
        confirmed |= expectations.expects_a_match();
    }
    if confirmed {
        result.outcome = Outcome::Confirmed;
    } else if checked {
        result.outcome = Outcome::Vacuous;
    }
    result
}

/// Sends the stage's request through the engine and compares the outcome; `None` when every expectation holds.
fn judge(program: &Program, stage: &Stage, expectations: &Expectations<'_>) -> Option<Failure> {
    if expectations.expect_error {
        return Some(Failure::ExpectError);
    }
    match observe(program, stage) {
        Ok(observed) => compare(expectations, &observed),
        Err(failure) => Some(failure),
    }
}

/// Sends the stage's request through a transaction and collects the matched rule ids and their log lines.
fn observe(program: &Program, stage: &Stage) -> Result<Observed, Failure> {
    let request = request::build(&stage.input)?;
    let verdict = evaluate(program, &request)?;
    Ok(Observed {
        matched: verdict.matched_rules.iter().map(|m| m.id).collect(),
        log: verdict
            .matched_rules
            .iter()
            .map(|m| log::render(CLIENT.client_addr, m))
            .collect(),
    })
}

/// Evaluates `request` in a fresh transaction, every phase, from the client the tests do not tell apart. A stage's
/// `port` is not passed on: the profile reads no variable of the connection's ports (D2). The benchmarks measure it
/// (D112).
///
/// # Errors
///
/// Returns the engine's refusal of the body or its failure of the transaction.
pub fn evaluate(program: &Program, request: &RawRequest) -> Result<Verdict, Failure> {
    let mut transaction = program.transaction(CLIENT, UniqueId::Absent, None);
    drive(&mut transaction, request)?;
    Ok(transaction.process_logging()?)
}

/// Like [`evaluate`], and adds the cost of each rule to `profile` (D190), for the benchmarks to measure what the
/// profile costs (D112).
///
/// # Errors
///
/// Returns the engine's refusal of the body or its failure of the transaction.
pub fn evaluate_profiled(
    program: &Program,
    request: &RawRequest,
    profile: &mut RuleProfile,
) -> Result<Verdict, Failure> {
    let mut transaction = program.profiled_transaction(CLIENT, UniqueId::Absent, None, profile);
    drive(&mut transaction, request)?;
    Ok(transaction.process_logging()?)
}

/// Feeds a request to a transaction in the order of `ARCHITECTURE.md` § Engine API, every phase.
///
/// The profile sets `SecRuleEngine DetectionOnly` (D52), where an interruption does not stop the evaluation, so the
/// feed does not stop on one either, and no deadline is given.
fn drive<'request>(
    transaction: &mut Transaction<'_, 'request>,
    request: &'request RawRequest,
) -> Result<(), Failure> {
    transaction.request_line(&request.method, &request.uri, &request.proto);
    for (name, value) in &request.headers {
        transaction.request_header(name, value);
    }
    let _ = transaction.process_request_headers()?; // in the Verdict
    if !request.body.is_empty() {
        transaction.request_body_chunk(&request.body)?;
    }
    let _ = transaction.process_request_body()?; // in the Verdict
    Ok(())
}

/// The `match_regex` must match a line of the log, the `no_match_regex` none (`go-ftw v2.8.0:runner/check_logs.go`).
///
/// Go's `regexp` and the `regex` crate differ in places, which [`crate::log`]'s module documentation lists (D217).
fn compare_log(expectations: &Expectations<'_>, log: &[String]) -> Result<(), Failure> {
    if let Some(pattern) = expectations.match_regex {
        let regex = Regex::new(pattern)?;
        if !log.iter().any(|line| regex.is_match(line)) {
            return Err(Failure::LogMissing(pattern.to_owned()));
        }
    }
    if let Some(pattern) = expectations.no_match_regex {
        let regex = Regex::new(pattern)?;
        if let Some(line) = log.iter().find(|line| regex.is_match(line)) {
            return Err(Failure::LogUnwanted {
                regex: pattern.to_owned(),
                line: line.clone(),
            });
        }
    }
    Ok(())
}

fn compare(expectations: &Expectations<'_>, observed: &Observed) -> Option<Failure> {
    if let Some(&id) = expectations
        .expect_ids
        .iter()
        .find(|id| !observed.matched.contains(id))
    {
        return Some(Failure::Missing(id));
    }
    if let Some(&id) = expectations
        .no_expect_ids
        .iter()
        .find(|id| observed.matched.contains(id))
    {
        return Some(Failure::Forbidden(id));
    }
    if let Err(failure) = compare_log(expectations, &observed.log) {
        return Some(failure);
    }
    // `status` is not compared: under `DetectionOnly`, the rig's status is the HTTP server's (D52, M0.8), and the
    // report counts the tests that expect one.
    None
}
