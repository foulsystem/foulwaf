//! Running a test through the engine and comparing the outcome with its expectations (D21, D52).
//!
//! A test is independent of every other: [`run_test`] takes a shared [`Program`] and one test, so a later change can
//! spread the tests over threads without touching this module.

use foulwaf_engine::{BodyError, Connection, Error, Program, RuleProfile, Transaction, Verdict};
use std::net::{IpAddr, Ipv4Addr};

use crate::corpus::TestRef;
use crate::overrides::Overrides;
use crate::request::{self, BuildError, RawRequest};
use crate::schema::{Output, Stage};

/// The `no_match_regex` of the tests that expect no rule to match, those of `999999.yml`: go-ftw searches the audit
/// log for a rule id and finds none.
const NO_RULE_ID_IN_LOG: &str = r#"\[id "\d+"\]"#;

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
    /// A test that expects no rule to match saw one.
    #[error("rule {0} matched where none should")]
    UnexpectedMatch(u32),
    /// `expect_error`: the request must fail at the transport, which there is no transport to do. The skip list
    /// covers the tests that expect it, or judges them on CRS's expectation without it ([`Expectation::Crs`]).
    #[error("expects a transport error, which the runner cannot produce")]
    ExpectError,
}

/// What running a test came to.
#[derive(Debug)]
pub enum Outcome {
    /// Every checked expectation held, and a stage expected rules (`expect_ids`): the engine matched each of them.
    Confirmed,
    /// Every checked expectation held, and all of them were absences (`no_expect_ids`, no rule logged): an engine
    /// that matches nothing passes too, so this says nothing about what the engine matches (D52).
    Vacuous,
    /// An expectation did not hold.
    Fail(Failure),
    /// Nothing the runner can compare was expected: the stages hold only a `status` (D52 leaves its comparison to
    /// M0.8) or a regex over the log text.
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
/// The regexes over the log text (`match_regex`, any `no_match_regex` but [`NO_RULE_ID_IN_LOG`]) are left out: the
/// engine writes no audit log. The ids the same stage expects are compared (D52).
#[derive(Debug, Default)]
struct Expectations<'a> {
    expect_ids: &'a [u32],
    no_expect_ids: &'a [u32],
    /// "No rule is logged": `no_match_regex` of `999999.yml`.
    no_rule: bool,
    status: Option<u16>,
    expect_error: bool,
}

impl<'a> Expectations<'a> {
    fn of(output: &'a Output) -> Self {
        let mut e = Self {
            status: output.status,
            expect_error: output.expect_error == Some(true),
            ..Self::default()
        };
        if let Some(log) = &output.log {
            e.expect_ids = log.expect_ids.as_deref().unwrap_or_default();
            e.no_expect_ids = log.no_expect_ids.as_deref().unwrap_or_default();
            e.no_rule = log.no_match_regex.as_deref() == Some(NO_RULE_ID_IN_LOG);
        }
        e
    }

    /// Whether anything the runner can compare is expected.
    fn checks_something(&self) -> bool {
        !self.expect_ids.is_empty() || !self.no_expect_ids.is_empty() || self.no_rule
    }
}

/// What the engine reported for a stage's request: the ids of the rules it would log (D52).
#[derive(Debug)]
struct Observed {
    matched: Vec<u32>,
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
        confirmed |= !expectations.expect_ids.is_empty();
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

/// Sends the stage's request through a transaction and collects the matched rule ids.
fn observe(program: &Program, stage: &Stage) -> Result<Observed, Failure> {
    let request = request::build(&stage.input)?;
    let verdict = evaluate(program, &request)?;
    Ok(Observed {
        matched: verdict.matched_rules.iter().map(|m| m.id).collect(),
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
    let mut transaction = program.transaction(CLIENT, None);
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
    let mut transaction = program.profiled_transaction(CLIENT, None, profile);
    drive(&mut transaction, request)?;
    Ok(transaction.process_logging()?)
}

/// Feeds a request to a transaction in the order of `ARCHITECTURE.md` § Engine API, every phase.
///
/// The profile sets `SecRuleEngine DetectionOnly` (D52), where an interruption does not stop the evaluation, so the
/// feed does not stop on one either, and no deadline is given.
fn drive<'r>(
    transaction: &mut Transaction<'_, 'r>,
    request: &'r RawRequest,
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
    if expectations.no_rule
        && let Some(&id) = observed.matched.first()
    {
        return Some(Failure::UnexpectedMatch(id));
    }
    // `status` is not compared: under `DetectionOnly`, the rig's status is the HTTP server's (D52, M0.8), and the
    // report counts the tests that expect one.
    None
}
