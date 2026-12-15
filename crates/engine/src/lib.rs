//! The engine: a library that loads the CRS-profile slice of SecLang (D2), compiles it to a flat program per
//! phase, and evaluates a request against that program.
//!
//! The engine knows no proxy and does no I/O (D10): no threads, no `unsafe`, no panics, no global mutable state.
//! Callers hand it bytes and get verdicts back.
//!
//! # Status
//!
//! This is the public API of ARCHITECTURE.md § Engine API, half built: [`Program::compile`] compiles SecLang
//! (M0.4, M0.5) into a flat program per phase, and a [`Transaction`] matches nothing yet. It exists so the
//! conformance runner drives the final API before the engine's logic lands (D22, D28). The evaluator replaces the
//! bodies, not the signatures.
//!
//! Every method takes bytes: the request is whatever the client sent, not necessarily UTF-8. A `Transaction<'p, 'r>`
//! borrows the [`Program`] for `'p` and the request bytes it is given for `'r`: the buffers must outlive the
//! transaction (D57).

#![forbid(unsafe_code)]

#[expect(
    dead_code,
    reason = "M0.6-M0.8, the evaluator, is the first reader of the ops"
)]
mod compile;
mod operator;
mod program;
#[expect(
    dead_code,
    reason = "M0.5, the compiler, is the first reader of the AST"
)]
mod seclang;
mod state;
mod transaction;
// Public, and hidden, for the differential tests and the fuzz target; it is not the engine API.
#[doc(hidden)]
pub mod transform;

pub use program::{CompileError, Program, Resolver, Source, Warning};
pub use transaction::{
    BodyError, Connection, Interruption, MatchedRule, Phase, Transaction, Verdict,
};
