//! The engine: a library that loads the CRS-profile slice of SecLang (D2), compiles it to a flat program per
//! phase, and evaluates a request against that program.
//!
//! The engine knows no proxy and does no I/O (D10): no threads, no `unsafe`, no panics, no global mutable state.
//! Callers hand it bytes and get verdicts back.
//!
//! # Status
//!
//! This is the public API of ARCHITECTURE.md § Engine API, as a stub (M0.3): [`Program::compile`] compiles nothing
//! and a [`Transaction`] matches nothing. It exists so the conformance runner drives the final API before any
//! engine code lands (D22, D28). M0.4 replaces the bodies, not the signatures.
//!
//! Every method takes bytes: the request is whatever the client sent, not necessarily UTF-8.

#![forbid(unsafe_code)]

mod program;
mod transaction;

pub use program::{CompileError, Program, Resolver, Source};
pub use transaction::{
    BodyError, Connection, Interruption, MatchedRule, Phase, Transaction, Verdict,
};
