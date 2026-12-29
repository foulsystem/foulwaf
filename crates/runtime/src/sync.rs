// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pool's and the audit writer's lock, queues and threads: std's, or Shuttle's in the tests of `--cfg shuttle`,
//! which then explore their schedules (D72, `just shuttle`). Ported from speculaire `crates/reflect/src/sync.rs` at
//! 397c06bd (D24).

#[cfg(not(all(test, shuttle)))]
pub(crate) use std::sync::{Condvar, Mutex, MutexGuard, mpsc};
#[cfg(not(all(test, shuttle)))]
pub(crate) use std::thread;

#[cfg(all(test, shuttle))]
pub(crate) use shuttle::sync::{Condvar, Mutex, MutexGuard, mpsc};
#[cfg(all(test, shuttle))]
pub(crate) use shuttle::thread;
