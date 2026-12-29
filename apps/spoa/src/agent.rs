// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The accept loop and the drain (D106): one task per HAProxy connection, each served by [`connection::serve`].
//!
//! A failure of an accept or of a connection is logged and never stops the agent (D37, D40). On shutdown the agent
//! stops accepting, tells every connection to drain (it answers what comes until it is idle, then says goodbye and
//! closes, `connection::serve`), and waits for them, but no longer than the budget: what is still open then is
//! aborted.

use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use foulwaf_runtime::Config;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::connection::{self, DRAIN_MARGIN, Limits, Submit};
use crate::telemetry::{self, Load};

/// How long the loop waits after a failed `accept` before it tries again: the failure is often the process being
/// out of file descriptors, which a busy loop would only make worse.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How long the drain may take (D106): a connection waits for its in-flight jobs for `queue_timeout`, then for an
/// evaluation of at most the longest `evaluation_timeout` of any application, and has [`DRAIN_MARGIN`] left to say
/// goodbye and close.
#[must_use]
pub fn drain_budget(config: &Config) -> Duration {
    let longest = config
        .applications
        .iter()
        .map(|application| application.evaluation_timeout)
        .max()
        .unwrap_or_default();
    config
        .queue_timeout
        .saturating_add(longest)
        .saturating_add(DRAIN_MARGIN)
}

/// The next connection to serve: it sets `TCP_NODELAY` on it (D106), the ACKs being small frames that must not
/// wait for Nagle, and retries after a failed `accept`.
async fn accept(listener: &TcpListener) -> TcpStream {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                if let Err(error) = stream.set_nodelay(true) {
                    tracing::warn!(%error, "cannot set TCP_NODELAY on a connection");
                }
                return stream;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot accept a connection");
                sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// Logs how a connection task ended, if it did not end well.
fn log_ended(connection: Result<(), tokio::task::JoinError>) {
    if let Err(error) = connection {
        tracing::error!(%error, "a connection task failed");
    }
}

/// Waits for `connections` for at most `budget`, then aborts the rest; returns how many it cut: a task that ended
/// before the abort reached it is not one.
async fn drain(connections: &mut JoinSet<()>, budget: Duration) -> usize {
    let finished = timeout(budget, async {
        while let Some(ended) = connections.join_next().await {
            log_ended(ended);
        }
    })
    .await;
    if finished.is_ok() {
        return 0;
    }
    connections.abort_all();
    let mut cut = 0_usize;
    // A task that ended by itself in the instant between the timeout and the abort ended well or panicked, and one
    // may panic as the abort drops it: none is a connection that was cut, and a panic is logged as the loop logs it.
    while let Some(ended) = connections.join_next().await {
        match ended {
            Err(error) if error.is_cancelled() => cut = cut.saturating_add(1),
            ended => log_ended(ended),
        }
    }
    cut
}

/// What the accept loop holds between its turns.
struct Accepting<S> {
    runtime: Arc<S>,
    load: Arc<Load>,
    limits: Limits,
    max_connections: NonZeroUsize,
    budget: Duration,
    shutdown: CancellationToken,
    places: Arc<Semaphore>,
    /// Whether the last connection met the cap: the warning is for the first of a run, a flood being one event.
    full: bool,
    connections: JoinSet<()>,
    number: u64,
}

impl<S> Accepting<S>
where
    S: Submit + Send + 'static,
{
    /// One turn of the loop: it joins the tasks that have ended, then waits for the next accept, the end of a
    /// task or the shutdown. Breaks once the shutdown is cancelled.
    ///
    /// It returns a `ControlFlow` and not a `bool`: cargo-mutants replaces a `bool` with `true`, a loop that never
    /// stops and never yields, which hangs the test runtime instead of failing a test (D218).
    ///
    /// The join of the ended tasks comes first and does not wait: a `JoinSet` keeps the entry of a task, its result
    /// with it, until the task is joined, and a `biased` `select!` never polls `join_next` while an accept is
    /// ready, so a flood of connections that open and close at once would grow the set without bound (D223).
    async fn turn(&mut self, listener: &TcpListener) -> ControlFlow<()> {
        while let Some(ended) = self.connections.try_join_next() {
            log_ended(ended);
        }
        tokio::select! {
            // Once it is cancelled, no connection is accepted.
            biased;
            () = self.shutdown.cancelled() => return ControlFlow::Break(()),
            stream = accept(listener) => self.admit(stream),
            Some(ended) = self.connections.join_next() => log_ended(ended),
        }
        ControlFlow::Continue(())
    }

    /// Serves `stream` in a task of its own, or closes it if `max_connections` are open (D223).
    fn admit(&mut self, stream: TcpStream) {
        let Ok(place) = Arc::clone(&self.places).try_acquire_owned() else {
            telemetry::refused();
            if !self.full {
                tracing::warn!(
                    max_connections = self.max_connections,
                    "too many connections: closing the ones over the cap"
                );
            }
            self.full = true;
            // The stream is dropped: HAProxy sees the close and fails the request at once (D223).
            return;
        };
        self.full = false;
        self.number = self.number.wrapping_add(1);
        let number = self.number;
        let (runtime, load, shutdown) = (
            Arc::clone(&self.runtime),
            Arc::clone(&self.load),
            self.shutdown.clone(),
        );
        let (limits, budget) = (self.limits, self.budget);
        let open = load.connection();
        self.connections.spawn(async move {
            let _open = open;
            let _place = place;
            if let Err(error) =
                connection::serve(stream, number, &*runtime, &load, limits, &shutdown, budget).await
            {
                tracing::warn!(connection = number, %error, "a connection failed");
            }
        });
    }
}

/// Serves `listener` until `shutdown` is cancelled, then drains. Each connection gets a number from 1, in the order
/// of the accepts (D100), and the bounds of `limits` (D103, D223); `load` counts connections and requests (D162).
/// A connection that finds `max_connections` open is closed at its accept (D223).
pub async fn run<S>(
    listener: TcpListener,
    runtime: Arc<S>,
    load: Arc<Load>,
    limits: Limits,
    max_connections: NonZeroUsize,
    budget: Duration,
    shutdown: CancellationToken,
) where
    S: Submit + Send + 'static,
{
    let mut accepting = Accepting {
        runtime,
        load,
        limits,
        max_connections,
        budget,
        shutdown,
        places: Arc::new(Semaphore::new(max_connections.get())),
        full: false,
        connections: JoinSet::new(),
        number: 0,
    };
    while accepting.turn(&listener).await.is_continue() {}
    drop(listener);
    let cut = drain(&mut accepting.connections, budget).await;
    if cut > 0 {
        tracing::warn!(
            cut,
            "connections still open after the drain budget were cut"
        );
    }
}

#[cfg(test)]
mod tests;
