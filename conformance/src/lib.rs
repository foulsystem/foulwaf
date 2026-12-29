// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The conformance runner as a library: the tests' YAML format, the selection, the run and the report (D21).
//!
//! The runner is not the engine: it reads files and may do I/O. Its request building (`request`) is its own and
//! shares nothing with the engine's request model.

pub mod baseline;
pub mod check;
pub mod corpus;
pub mod log;
pub mod overrides;
pub mod profile;
pub mod report;
pub mod request;
pub mod schema;
pub mod selection;
pub mod skip;
