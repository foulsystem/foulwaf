// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The operations endpoint on `metrics.bind` (D84, D106): `/healthz`, `/readyz` and `/metrics`, over plain HTTP, and
//! `/debug/rules` when the rule profile is on (D190).
//!
//! The exporter's own listener cannot answer the two probes, so the app serves all three: hyper, on the agent's
//! tokio runtime, HTTP/1.1 in cleartext (D214); a request older than HTTP/1.1 is answered 505. The endpoint is bounded
//! as coraza-spoa's metrics server is (`main.go:155-161` at 381ab07, `ReadHeaderTimeout` 5 s, `WriteTimeout` 10 s,
//! `IdleTimeout` 60 s), as far as hyper has the knobs: a header read timeout, and, for what it has no timeout for (a
//! write, an idle connection), one lifetime for the whole connection. A scrape renders the metrics through a closure,
//! which keeps the endpoint free of the global recorder, in the format its `Accept` header asks for: protobuf, which
//! carries the native histograms, or text (D160).

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ACCEPT, ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::http::uri::PathAndQuery;
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

pub mod rules;

use rules::Rules;

/// The content type of the probes.
const TEXT: &str = "text/plain; charset=utf-8";

/// The content type of a Prometheus scrape, text format 0.0.4.
const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The media type of a Prometheus protobuf scrape, without its parameters.
const PROTOBUF_TYPE: &str = "application/vnd.google.protobuf";

/// The content type of a Prometheus protobuf scrape: length-delimited `MetricFamily` messages, the one protobuf
/// encoding Prometheus asks for (`v3.16.0:config/config.go:597`).
const PROTOBUF: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";

/// The exposition formats `/metrics` serves (D160).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposition {
    /// The text format 0.0.4: every metric but the native histograms, which it cannot carry.
    Text,
    /// Length-delimited protobuf `MetricFamily` messages: every metric, the native histograms included.
    Protobuf,
}

impl Exposition {
    /// The format a scrape whose `Accept` header is `accept` gets: protobuf when a media range names it with a
    /// non-zero weight, as a Prometheus that scrapes native histograms does (`v3.16.0:scrape/scrape.go:794-810`), and
    /// text otherwise, a wildcard included. The weights do not rank protobuf against text: protobuf carries everything
    /// text does, and more.
    #[must_use]
    pub fn negotiate(accept: &[u8]) -> Self {
        let Ok(accept) = std::str::from_utf8(accept) else {
            return Self::Text;
        };
        if accept.split(',').any(names_protobuf) {
            Self::Protobuf
        } else {
            Self::Text
        }
    }

    const fn content_type(self) -> &'static str {
        match self {
            Self::Text => PROMETHEUS,
            Self::Protobuf => PROTOBUF,
        }
    }
}

/// Whether the media range `range` of an `Accept` header asks for the protobuf this endpoint serves: its type, any
/// `proto` and `encoding` parameter naming what [`PROTOBUF`] does, and no zero weight (RFC 9110 § 12.4.2, 12.5.1).
fn names_protobuf(range: &str) -> bool {
    let mut parts = range.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|essence| essence.eq_ignore_ascii_case(PROTOBUF_TYPE))
    {
        return false;
    }
    parts.all(|parameter| {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        let (name, value) = (name.trim(), value.trim().trim_matches('"'));
        if name.eq_ignore_ascii_case("proto") {
            value == "io.prometheus.client.MetricFamily"
        } else if name.eq_ignore_ascii_case("encoding") {
            value == "delimited"
        } else if name.eq_ignore_ascii_case("q") {
            value.parse::<f64>().is_ok_and(|weight| weight > 0.0)
        } else {
            true
        }
    })
}

/// The content type of `/debug/rules`.
const JSON: &str = "application/json";

/// The methods the endpoint answers.
const ALLOWED: &str = "GET, HEAD";

/// How long the accept loop waits after an `accept` that failed, so that a persistent error (no file descriptor
/// left) does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Why the endpoint did not start.
#[derive(Debug, Error)]
#[error("cannot bind the metrics endpoint on {addr}: {source}")]
pub struct Error {
    /// The address.
    addr: SocketAddr,
    /// What the system reported.
    source: io::Error,
}

/// The connections the endpoint serves at once (D106), which the agent's count of open files reserves (D223).
pub const MAX_CONNECTIONS: usize = 128;

/// The bounds of the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How many connections are served at once; over it, a new connection is closed at once.
    pub max_connections: usize,
    /// How long a request's headers may take to arrive (`ReadHeaderTimeout`, 5 s in coraza-spoa).
    pub header_timeout: Duration,
    /// How long a connection may last, whatever it does: hyper has no write or idle timeout (`WriteTimeout` 10 s and
    /// `IdleTimeout` 60 s in coraza-spoa), so a client that reads slowly or says nothing is cut here.
    pub lifetime: Duration,
    /// How long a connection that is told to stop may take to finish its request before it is cut.
    pub grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            header_timeout: Duration::from_secs(5),
            lifetime: Duration::from_secs(60),
            grace: Duration::from_secs(2),
        }
    }
}

/// What the endpoint answers: a status, a content type and a body.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Answer {
    fn text(status: StatusCode, body: &str) -> Self {
        Self {
            status,
            content_type: TEXT,
            body: body.as_bytes().to_vec(),
        }
    }
}

/// The answer to `method` on `target`, the path and query, asked in `version`; `render` produces the metrics in
/// `exposition`, and only `/metrics` calls it; `rules`, when the rule profile is on, answers `/debug/rules`.
fn route(
    method: &Method,
    version: Version,
    target: &str,
    ready: bool,
    exposition: Exposition,
    render: impl FnOnce(Exposition) -> Vec<u8>,
    rules: Option<&Rules>,
) -> Answer {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if version < Version::HTTP_11 {
        return Answer::text(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "HTTP/1.1 or later\n",
        );
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        return Answer::text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    }
    match path {
        "/healthz" => Answer::text(StatusCode::OK, "ok\n"),
        "/readyz" if ready => Answer::text(StatusCode::OK, "ready\n"),
        "/readyz" => Answer::text(StatusCode::SERVICE_UNAVAILABLE, "not ready\n"),
        "/metrics" => Answer {
            status: StatusCode::OK,
            content_type: exposition.content_type(),
            body: render(exposition),
        },
        "/debug/rules" if let Some(rules) = rules => rules::answer(rules, query),
        _ => Answer::text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

/// What the answers depend on.
#[derive(Clone)]
struct Probes {
    ready: Arc<AtomicBool>,
    render: Arc<dyn Fn(Exposition) -> Vec<u8> + Send + Sync>,
    rules: Option<Arc<Rules>>,
}

impl Probes {
    fn respond(&self, request: &Request<Incoming>) -> Response<Full<Bytes>> {
        let exposition = request
            .headers()
            .get_all(ACCEPT)
            .iter()
            .map(|accept| Exposition::negotiate(accept.as_bytes()))
            .find(|exposition| *exposition == Exposition::Protobuf)
            .unwrap_or(Exposition::Text);
        let answer = route(
            request.method(),
            request.version(),
            request
                .uri()
                .path_and_query()
                .map_or("/", PathAndQuery::as_str),
            self.ready.load(Ordering::Acquire),
            exposition,
            |exposition| (self.render)(exposition),
            self.rules.as_deref(),
        );
        let mut response = Response::new(Full::new(Bytes::from(answer.body)));
        *response.status_mut() = answer.status;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(answer.content_type));
        if answer.status == StatusCode::METHOD_NOT_ALLOWED {
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static(ALLOWED));
        }
        response
    }
}

/// The running endpoint. Dropping it asks it to stop; [`Ops::stop`] waits for it.
#[derive(Debug)]
pub struct Ops {
    addr: SocketAddr,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl Ops {
    /// Binds `addr` and serves on the current runtime: `/readyz` answers 200 while `ready` is set and 503 otherwise,
    /// `/metrics` answers what `render` returns in the [`Exposition`] the scrape asks for, and `/debug/rules` what
    /// `rules` does, when there is one, and 404 otherwise. The endpoint is bound when this returns.
    ///
    /// # Errors
    ///
    /// The address cannot be bound.
    pub async fn start(
        addr: SocketAddr,
        ready: Arc<AtomicBool>,
        render: impl Fn(Exposition) -> Vec<u8> + Send + Sync + 'static,
        rules: Option<Arc<Rules>>,
        limits: Limits,
    ) -> Result<Self, Error> {
        let bound = async {
            let listener = TcpListener::bind(addr).await?;
            Ok((listener.local_addr()?, listener))
        };
        let (addr, listener) = bound.await.map_err(|source| Error { addr, source })?;
        let stop = CancellationToken::new();
        let probes = Probes {
            ready,
            render: Arc::new(render),
            rules,
        };
        let task = tokio::spawn(accept_loop(listener, probes, limits, stop.clone()));
        Ok(Self {
            addr,
            stop,
            task: Some(task),
        })
    }

    /// The address the endpoint listens on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting, tells the connections to finish their request, and returns once they have, or have been cut
    /// after [`Limits::grace`].
    pub async fn stop(mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take()
            && let Err(error) = task.await
        {
            tracing::error!(%error, "the metrics endpoint's task failed");
        }
    }
}

impl Drop for Ops {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Serves each connection on a task of its own, up to the cap, until `stop`; then waits for them.
async fn accept_loop(
    listener: TcpListener,
    probes: Probes,
    limits: Limits,
    stop: CancellationToken,
) {
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let builder = Arc::new(builder(&limits));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            Some(ended) = connections.join_next() => {
                if let Err(error) = ended {
                    tracing::error!(%error, "a metrics connection's task failed");
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                        connections.spawn(serve_connection(
                            stream,
                            probes.clone(),
                            Arc::clone(&builder),
                            limits,
                            stop.clone(),
                            permit,
                        ));
                    } else {
                        // The stream is dropped: the client sees the close.
                        tracing::debug!(%peer, "too many metrics connections: closed");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot accept a metrics connection");
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = sleep(ACCEPT_BACKOFF) => {}
                    }
                }
            },
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// HTTP/1.1, with the header read timeout.
fn builder(limits: &Limits) -> Builder {
    let mut builder = Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout);
    builder
}

/// One connection, for at most [`Limits::lifetime`]; on `stop`, it finishes its request and closes, within
/// [`Limits::grace`]. `permit` is its place under the cap.
async fn serve_connection(
    stream: TcpStream,
    probes: Probes,
    builder: Arc<Builder>,
    limits: Limits,
    stop: CancellationToken,
    permit: OwnedSemaphorePermit,
) {
    let service = service_fn(|request: Request<Incoming>| {
        std::future::ready(Ok::<_, Infallible>(probes.respond(&request)))
    });
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let served = async {
        tokio::select! {
            result = connection.as_mut() => result,
            () = stop.cancelled() => {
                connection.as_mut().graceful_shutdown();
                timeout(limits.grace, connection.as_mut()).await.unwrap_or(Ok(()))
            }
        }
    };
    match timeout(limits.lifetime, served).await {
        Ok(Ok(())) => {}
        // A client that resets, or speaks garbage, is its own business.
        Ok(Err(error)) => tracing::debug!(%error, "a metrics connection ended with an error"),
        Err(_) => tracing::debug!("a metrics connection reached its lifetime: cut"),
    }
    drop(permit);
}

#[cfg(test)]
mod tests;
