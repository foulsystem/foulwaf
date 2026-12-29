// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The HAProxy SPOA integration: translates the coraza-spoa wire contract (D15) into runtime calls.
//!
//! It holds no runtime logic (D29). The binary (`main.rs`) is thin; the decoders of what a client sends live in this
//! library so that `fuzz/` can reach them (D22).

pub mod ack;
pub mod agent;
pub mod codec;
pub mod connection;
pub mod exposition;
pub mod headers;
pub mod notify;
pub mod ops;
#[cfg(test)]
mod spec;
pub mod telemetry;
// The runtime's log capture, compiled here: it is private to the runtime's tests.
#[cfg(test)]
#[path = "../../../crates/runtime/src/testlog.rs"]
mod testlog;
