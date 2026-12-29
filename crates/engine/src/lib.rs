// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine: a library that loads the CRS-profile slice of SecLang (D2), compiles it to a flat program per
//! phase, and evaluates a request against that program.
//!
//! The engine knows no proxy and does no I/O (D10): no threads, no `unsafe`, no panics, no global mutable state.
//! Callers hand it bytes and get verdicts back.
//!
//! # Status
//!
//! This is the public API of ARCHITECTURE.md § Engine API: [`Program::compile`] compiles SecLang into a
//! flat program per phase, and a [`Transaction`] evaluates a request against it (D58).
//!
//! Every method takes bytes: the request is whatever the client sent, not necessarily UTF-8. A
//! `Transaction<'program, 'request>` borrows the [`Program`] for `'program` and the request bytes it is given for
//! `'request`: the buffers must outlive the transaction (D57).

#![forbid(unsafe_code)]

mod compile;
mod deadline;
mod eval;
mod operator;
mod profile;
mod program;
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

pub use profile::{RuleCost, RuleProfile};
pub use program::{
    BodyGuardFault, CompileError, Program, Resolver, Source, UnevaluatedRule, Warning,
};
// Public for the integrations that decode what Go code trims, as the agent's text headers (D102).
pub use state::gostr::trim_unicode;
pub use transaction::{
    BodyError, Connection, DEFAULT_DENY_STATUS, Error, Interruption, MatchedRule, MatchedValue,
    Outcome, Phase, RuleEngine, Severity, Transaction, UniqueId, Verdict,
};
