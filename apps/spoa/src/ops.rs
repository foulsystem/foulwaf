//! The operations endpoint on `metrics.bind` (D84, D106): `/healthz`, `/readyz` and `/metrics`, over plain HTTP.
//!
//! The exporter's own listener cannot answer the two probes, so the app serves all three: hyper, on the agent's
//! tokio runtime, HTTP/1.1 and HTTP/2 in cleartext (`hyper-util`'s auto connection); a request older than HTTP/1.1 is
//! answered 505. The endpoint is bounded as coraza-spoa's metrics server is (`main.go:155-161` at 381ab07,
//! `ReadHeaderTimeout` 5 s, `WriteTimeout` 10 s, `IdleTimeout` 60 s), as far as hyper has the knobs: a header read
//! timeout, and, for what it has no timeout for (a write, an idle connection, an HTTP/2 preface), one lifetime for
//! the whole connection. A scrape renders the metrics through a closure, which keeps the endpoint free of the global
//! recorder.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// The content type of the probes.
const TEXT: &str = "text/plain; charset=utf-8";

/// The content type of a Prometheus scrape, text format 0.0.4.
const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";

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
            max_connections: 128,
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
    body: String,
}

impl Answer {
    fn text(status: StatusCode, body: &str) -> Self {
        Self {
            status,
            content_type: TEXT,
            body: body.to_owned(),
        }
    }
}

/// The answer to `method` on `path`, asked in `version`; `render` produces the metrics, and only `/metrics` calls it.
fn route(
    method: &Method,
    version: Version,
    path: &str,
    ready: bool,
    render: impl FnOnce() -> String,
) -> Answer {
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
            content_type: PROMETHEUS,
            body: render(),
        },
        _ => Answer::text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

/// What the answers depend on.
#[derive(Clone)]
struct Probes {
    ready: Arc<AtomicBool>,
    render: Arc<dyn Fn() -> String + Send + Sync>,
}

impl Probes {
    fn respond(&self, request: &Request<Incoming>) -> Response<Full<Bytes>> {
        let answer = route(
            request.method(),
            request.version(),
            request.uri().path(),
            self.ready.load(Ordering::Acquire),
            || (self.render)(),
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
    /// and `/metrics` answers what `render` returns. The endpoint is bound when this returns.
    ///
    /// # Errors
    ///
    /// The address cannot be bound.
    pub async fn start(
        addr: SocketAddr,
        ready: Arc<AtomicBool>,
        render: impl Fn() -> String + Send + Sync + 'static,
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

/// HTTP/1.1 and HTTP/2, told apart by the preface, with the header read timeout.
fn builder(limits: &Limits) -> Builder<TokioExecutor> {
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout);
    builder
}

/// One connection, for at most [`Limits::lifetime`]; on `stop`, it finishes its request and closes, within
/// [`Limits::grace`]. `permit` is its place under the cap.
async fn serve_connection(
    stream: TcpStream,
    probes: Probes,
    builder: Arc<Builder<TokioExecutor>>,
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
