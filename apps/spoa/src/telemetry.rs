// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The metrics of the SPOE layer (D162): the connections, the NOTIFYs in flight, the DISCONNECT frames, and the
//! errors that end no connection. The gauges are counted in [`Load`] and set by [`Load::publish`] before each
//! scrape, as every gauge is (D161); the counters are counted where they happen.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use metrics::{counter, describe_counter, describe_gauge, gauge};

pub mod process;
use spop::StatusCode;

/// Who sent the DISCONNECT frame that ended a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// The agent: a violation of the protocol, or the end of the drain.
    Agent,
    /// HAProxy.
    Haproxy,
}

impl Side {
    const fn label(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Haproxy => "haproxy",
        }
    }
}

/// An error of the SPOE layer that answers or loses one NOTIFY and ends no connection, counted in
/// `foulwaf_errors_total` beside the runtime's kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// A NOTIFY that is not a request: answered with `error` set.
    BadNotify,
    /// A request's task that ended without its ACK: HAProxy times that request out.
    TaskFailed,
}

impl Error {
    const fn label(self) -> &'static str {
        match self {
            Self::BadNotify => "bad_notify",
            Self::TaskFailed => "task_failed",
        }
    }
}

/// Counts `error` in `foulwaf_errors_total{kind}`.
pub(crate) fn error(error: Error) {
    counter!("foulwaf_errors_total", "kind" => error.label()).increment(1);
}

/// Counts a DISCONNECT frame `side` sent with `status` in `foulwaf_spoe_disconnects_total{side,status}`. The status
/// is its number for those SPOE assigns, `other` for any other: HAProxy's is read off the wire, and a label must not
/// take whatever it sends.
pub(crate) fn disconnected(side: Side, status: StatusCode) {
    let status = match status {
        StatusCode::Other(_) => "other".to_owned(),
        assigned => assigned.to_u32().to_string(),
    };
    counter!("foulwaf_spoe_disconnects_total", "side" => side.label(), "status" => status)
        .increment(1);
}

/// Counts a connection closed at its accept because the agent held `max_connections` (D223), in
/// `foulwaf_spoe_connections_refused_total`.
pub(crate) fn refused() {
    counter!("foulwaf_spoe_connections_refused_total").increment(1);
}

/// Counts a connection closed after `idle_timeout` with nothing to carry (D223), in
/// `foulwaf_spoe_connections_idle_closed_total`.
pub(crate) fn idle_closed() {
    counter!("foulwaf_spoe_connections_idle_closed_total").increment(1);
}

/// The connections open and the NOTIFYs in flight, for the gauges.
#[derive(Debug, Default)]
pub struct Load {
    connections: AtomicUsize,
    in_flight: AtomicUsize,
}

impl Load {
    /// An accepted connection, counted in `foulwaf_spoe_connections_total`, and open until the guard drops.
    pub(crate) fn connection(self: &Arc<Self>) -> Held {
        counter!("foulwaf_spoe_connections_total").increment(1);
        Held::new(self, |load| &load.connections)
    }

    /// A NOTIFY submitted to the runtime, in flight until the guard drops: its ACK is built, or its task aborted.
    pub(crate) fn request(self: &Arc<Self>) -> Held {
        Held::new(self, |load| &load.in_flight)
    }

    /// Sets the gauges of the SPOE layer to their values now (D161).
    #[expect(
        clippy::cast_precision_loss,
        reason = "gauges; a count of connections or requests is far below 2^52"
    )]
    pub fn publish(&self) {
        gauge!("foulwaf_spoe_connections").set(self.connections.load(Ordering::Relaxed) as f64);
        gauge!("foulwaf_spoe_in_flight").set(self.in_flight.load(Ordering::Relaxed) as f64);
    }
}

/// One connection or one request counted in a [`Load`], until it drops.
#[derive(Debug)]
pub(crate) struct Held {
    load: Arc<Load>,
    count: fn(&Load) -> &AtomicUsize,
}

impl Held {
    fn new(load: &Arc<Load>, count: fn(&Load) -> &AtomicUsize) -> Self {
        count(load).fetch_add(1, Ordering::Relaxed);
        Self {
            load: Arc::clone(load),
            count,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        (self.count)(&self.load).fetch_sub(1, Ordering::Relaxed);
    }
}

/// Describes the metrics of the SPOE layer, for an exporter that prints help text. `foulwaf_errors_total` is the
/// runtime's to describe.
pub fn describe() {
    describe_gauge!(
        "foulwaf_spoe_connections",
        "HAProxy connections open, health checks included."
    );
    describe_counter!(
        "foulwaf_spoe_connections_total",
        "HAProxy connections accepted, health checks included."
    );
    describe_counter!(
        "foulwaf_spoe_connections_refused_total",
        "HAProxy connections closed at their accept, the agent holding `max_connections`."
    );
    describe_counter!(
        "foulwaf_spoe_connections_idle_closed_total",
        "HAProxy connections the agent closed after `idle_timeout`, with no frame and nothing in flight."
    );
    describe_gauge!(
        "foulwaf_spoe_in_flight",
        "NOTIFYs submitted for evaluation and not answered yet, on every connection."
    );
    describe_counter!(
        "foulwaf_spoe_disconnects_total",
        "DISCONNECT frames that ended a connection, by the side that sent it and its status."
    );
}

#[cfg(test)]
pub(crate) mod tests;
