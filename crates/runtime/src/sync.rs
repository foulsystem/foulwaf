//! The pool's and the audit writer's lock, queues and threads: std's, or Shuttle's in the tests of `--cfg shuttle`,
//! which then explore their schedules (D72, `just shuttle`). Ported from speculaire `crates/reflect/src/sync.rs` at
//! 397c06bd (D24).

#[cfg(not(all(test, shuttle)))]
pub(crate) use std::sync::{Mutex, mpsc};
#[cfg(not(all(test, shuttle)))]
pub(crate) use std::thread;

#[cfg(all(test, shuttle))]
pub(crate) use shuttle::sync::{Mutex, mpsc};
#[cfg(all(test, shuttle))]
pub(crate) use shuttle::thread;
