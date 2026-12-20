//! The engine: a library that loads the CRS-profile slice of SecLang (D2), compiles it to a flat program per
//! phase, and evaluates a request against that program.
//!
//! The engine knows no proxy and does no I/O (D10): no threads, no `unsafe`, no panics, no global mutable state.
//! Callers hand it bytes and get verdicts back.
//!
//! # Status
//!
//! This is the public API of ARCHITECTURE.md § Engine API: [`Program::compile`] compiles SecLang (M0.4, M0.5) into a
//! flat program per phase, and a [`Transaction`] evaluates a request against it (M0.8, D58). The body processors
//! (M0.11) are not in yet: `request_body_chunk` accepts and ignores the body.
//!
//! Every method takes bytes: the request is whatever the client sent, not necessarily UTF-8. A `Transaction<'p, 'r>`
//! borrows the [`Program`] for `'p` and the request bytes it is given for `'r`: the buffers must outlive the
//! transaction (D57).

#![forbid(unsafe_code)]

#[expect(
    dead_code,
    reason = "fields the evaluator does not read yet: `audit_log`, `ver`, `site` and `stats`; `required_literal`, which D10's prefilter would read and a profile has not asked for (D33); `Deferred`, the operators of M1"
)]
mod compile;
mod deadline;
mod eval;
mod operator;
mod program;
#[expect(
    dead_code,
    reason = "M0.5, the compiler, is the first reader of the AST"
)]
mod seclang;
mod state;
mod step;
mod transaction;
// Public, and hidden, for the differential tests and the fuzz target; it is not the engine API.
#[doc(hidden)]
pub mod transform;
// Public, and hidden, for the differential tests and the fuzz targets (D11, D22); it is not the engine API.
#[doc(hidden)]
pub use operator::libinjection;

pub use program::{CompileError, Program, Resolver, Source, Warning};
// Public for the integrations that decode what Go code trims, as the agent's text headers (D102).
pub use state::gostr::trim_unicode;
pub use transaction::{
    BodyError, Connection, DEFAULT_DENY_STATUS, Error, Interruption, MatchedRule, Outcome, Phase,
    RuleEngine, Severity, Transaction, Verdict,
};
