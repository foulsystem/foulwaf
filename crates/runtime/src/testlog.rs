// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Captures what the tracing events of a test write, for the tests that read a log (D28).

use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex};

use tracing::Dispatch;
use tracing::subscriber::{DefaultGuard, NoSubscriber};
use tracing_subscriber::fmt::MakeWriter;

/// A dispatcher that lives as long as the process, so that a capture is never the only one registered.
///
/// With a single registered dispatcher, a callsite's interest is cached from the default of the thread that reaches it
/// first (`tracing-core v0.1.37:src/callsite.rs:543-547`, `:563-565`): a test without a capture, on another thread,
/// caches `never` and silences the callsite for the capture. With two, every callsite asks them all.
static SECOND: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(NoSubscriber::default()));

/// What the tracing events of a test wrote, one line each.
#[derive(Clone, Default)]
pub(crate) struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("not poisoned")).into_owned()
    }
}

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("not poisoned")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Log {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

/// Captures the events of this thread, which is every task of a `current_thread` test, until the guard drops.
pub(crate) fn capture() -> (Log, DefaultGuard) {
    ask_every_subscriber();
    let log = Log::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    (log, tracing::subscriber::set_default(subscriber))
}

/// Registers [`SECOND`]; a test that builds its own subscriber calls it first, as [`capture`] does.
pub(crate) fn ask_every_subscriber() {
    LazyLock::force(&SECOND);
}

/// A warning, at one callsite for the test below.
fn warn() {
    tracing::warn!("reached");
}

#[test]
fn a_callsite_another_thread_reaches_first_still_writes_to_the_capture() {
    let (log, _guard) = capture();
    std::thread::spawn(warn).join().expect("the thread returns");
    warn();
    assert!(log.text().contains("reached"), "{}", log.text());
}
