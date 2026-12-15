//! The transaction: one request's evaluation state, and what it returns.

use std::marker::PhantomData;
use std::net::IpAddr;

use crate::program::Program;

/// The two ends of the connection a request arrived on.
#[derive(Clone, Copy, Debug)]
pub struct Connection {
    /// The client's address (`REMOTE_ADDR`).
    pub client_addr: IpAddr,
    /// The client's port (`REMOTE_PORT`).
    pub client_port: u16,
    /// The address the client connected to (`SERVER_ADDR`).
    pub server_addr: IpAddr,
    /// The port the client connected to (`SERVER_PORT`).
    pub server_port: u16,
}

/// The phase that produced an [`Interruption`].
///
/// Only the request phases exist (D4); response phases are added without breaking callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// Phase 1: request headers.
    RequestHeaders,
    /// Phase 2: request body.
    RequestBody,
}

/// A rule's order to stop processing the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interruption {
    /// The id of the rule that interrupted.
    pub rule_id: u32,
    /// The HTTP status the rule asks for.
    pub status: u16,
    /// The phase the rule ran in.
    pub phase: Phase,
}

/// A rule that matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchedRule {
    /// The rule's id.
    pub id: u32,
}

/// What [`Transaction::process_logging`] returns: the matched rules and the anomaly scores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// The rules CRS would log, in the order they matched: a `nolog` rule never appears, and a chain appears once,
    /// through its starter. This is the set the tests' `expect_ids` and `no_expect_ids` are read against (D52).
    pub matched_rules: Vec<MatchedRule>,
    /// `TX:inbound_anomaly_score`, the sum of the per-paranoia-level scores CRS keeps.
    pub inbound_anomaly_score: u32,
}

/// A body that could not be buffered.
#[derive(Debug, thiserror::Error)]
pub enum BodyError {
    /// The body is past the configured limit and the limit action is to reject.
    #[error("request body exceeds the configured limit")]
    LimitExceeded,
}

/// One request's evaluation state, owned by one thread. Call the methods in the order of the phases.
///
/// `'p` is the [`Program`] and `'r` the request: the request line and the headers are not copied, so the buffers
/// handed to [`Transaction::request_line`] and [`Transaction::request_header`] must outlive the transaction (D57).
/// Values derived from the body (M0.11) are owned, because chunks arrive across calls and none outlives its call.
#[derive(Debug)]
pub struct Transaction<'p, 'r> {
    program: PhantomData<&'p Program>,
    request: PhantomData<&'r [u8]>,
}

#[expect(
    unused_variables,
    reason = "M0.3 stub: the transaction matches nothing until M0.4"
)]
impl<'p, 'r> Transaction<'p, 'r> {
    pub(crate) fn new(program: &'p Program, conn: Connection) -> Self {
        Self {
            program: PhantomData,
            request: PhantomData,
        }
    }

    /// Records the request line: method, request target as sent, and protocol (`HTTP/1.1`; empty if absent).
    pub fn request_line(&mut self, method: &'r [u8], uri: &'r [u8], proto: &'r [u8]) {}

    /// Records one request header, in the order received.
    pub fn request_header(&mut self, name: &'r [u8], value: &'r [u8]) {}

    /// Runs phase 1. Returns the interruption, if a rule interrupts.
    #[must_use]
    pub fn process_request_headers(&mut self) -> Option<Interruption> {
        None
    }

    /// Appends a chunk to the request body, within the configured limits and limit actions.
    ///
    /// # Errors
    ///
    /// Returns [`BodyError::LimitExceeded`] when the limit action rejects the body.
    pub fn request_body_chunk(&mut self, chunk: &[u8]) -> Result<(), BodyError> {
        Ok(())
    }

    /// Tells the engine that the body it got is not the whole body (D35). Call it only when the integration knows.
    pub fn request_body_truncated(&mut self) {}

    /// Runs phase 2. Returns the interruption, if a rule interrupts.
    ///
    /// # Errors
    ///
    /// Returns a [`BodyError`] when the body cannot be processed under the configured limits.
    pub fn process_request_body(&mut self) -> Result<Option<Interruption>, BodyError> {
        Ok(None)
    }

    /// Ends the transaction and returns its [`Verdict`]: the matched rules and the anomaly scores.
    #[must_use]
    pub fn process_logging(self) -> Verdict {
        Verdict::default()
    }
}
