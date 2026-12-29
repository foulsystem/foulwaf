// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One HAProxy connection: the handshake, then the NOTIFYs, pipelined, each answered by its ACK (D17, D103).
//!
//! [`serve`] is the whole life of a connection, over any byte stream. Accepting sockets, `TCP_NODELAY` included, and
//! the drain's overall bound are the app's (D103, D106); the shutdown signal it passes, and the budget, make the
//! connection drain as D106 says.
//!
//! One task serves the connection, and a task per NOTIFY in flight, in a `JoinSet` the connection owns, awaits the
//! runtime's reply and builds the ACK:
//!
//! ```text
//!  serve (one task)                                       one task per NOTIFY
//!  select! ┬─ read a frame (while in flight < max_in_flight) ─ NOTIFY ─ submit ─►  await the reply ─► ACK
//!          └─ the first task to finish ◄──────────────────────────────────────────────────────────────┘
//!             write its ACK, flush
//! ```
//!
//! ACKs leave in the order evaluations finish, not the order they came in. The bound is the set's length: past
//! `max_in_flight` the connection stops reading, and a write that waits for HAProxy to read pauses reading too
//! (D103). A task is aborted with the connection, whichever way it ends.
//!
//! On the shutdown signal the connection goes on reading and answering, and ends with AGENT-DISCONNECT 0 at the first
//! moment it has nothing in flight and no frame half read, or at the end of the budget, whatever is in flight (the
//! drain, D106). It then closes its write side and reads what HAProxy still sends until HAProxy closes, so that the
//! close is not a reset that destroys the goodbye (a lingering close).
//!
//! A failure of one request answers that request and nothing more (D37, D40): the connection ends only for a frame
//! that breaks the protocol, which is answered with AGENT-DISCONNECT, or for a transport that fails.

// Frames come from the peer: nothing indexes, and nothing overflows (D10, D39).
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use foulwaf_runtime::{Failure, Request, Runtime, Submitted};
use spop::frame::Message;
use spop::frames::{Ack, AgentDisconnect, AgentHello, FrameCapabilities};
use spop::{FramePayload, FrameType, SpopFrame, StatusCode, TypedData};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::select;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::ack::{self, Answer, FrameSize, FrameSizeTooSmall, Target};
use crate::codec::{self, Codec, Refusal};
use crate::notify::{self, Ids};
use crate::telemetry::{self, Load, Side};

/// What one read from the stream asks for.
const READ_CHUNK: usize = 4096;

/// How long before the end of the drain's budget a connection stops answering: the time left to say goodbye and to
/// close in, a request that takes the whole of `queue_timeout` and `evaluation_timeout` being answered before it.
pub const DRAIN_MARGIN: Duration = Duration::from_millis(250);

/// The bounds on one connection (D103, D223).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The NOTIFYs in flight at once.
    pub max_in_flight: NonZeroUsize,
    /// How long a connection may take from its accept to its AGENT-HELLO; a connection past it is closed.
    pub handshake_timeout: Duration,
    /// How long a connection past its handshake may go with no frame and nothing in flight (D223).
    pub idle_timeout: Duration,
}

/// What the connection hands the runtime: a request, and a reply to await.
///
/// [`Runtime`] is the one implementation; the tests stand in for it with replies they complete themselves (D28).
pub trait Submit: Sync {
    /// Queues `request`, as [`Runtime::submit`] does: without blocking, and with the failure in the reply.
    fn submit(&self, request: Request) -> Submitted;
}

impl Submit for Runtime {
    fn submit(&self, request: Request) -> Submitted {
        Self::submit(self, request)
    }
}

/// Why the agent ends the connection with AGENT-DISCONNECT. [`Violation::status`] is its status; D103 gives the
/// reasons.
#[derive(Debug, Error)]
enum Violation {
    /// The first frame is not HAPROXY-HELLO: status 4.
    #[error("the first frame is not HAPROXY-HELLO")]
    NotHello,
    /// A HAPROXY-HELLO after the handshake: status 4.
    #[error("a second HAPROXY-HELLO")]
    SecondHello,
    /// STREAM-ID or FRAME-ID the frame type does not allow: status 4.
    #[error("{kind:?} with stream-id {stream} and frame-id {frame}")]
    Ids {
        kind: FrameType,
        stream: u64,
        frame: u64,
    },
    /// HAProxy announces no version of the major the agent speaks: status 8.
    #[error("HAPROXY-HELLO announces no version the agent speaks")]
    NoVersion,
    /// HAProxy announces a `max-frame-size` under the smallest the protocol permits: status 9.
    #[error(transparent)]
    FrameSize(#[from] FrameSizeTooSmall),
    /// The codec refused a frame, or the frame is of a type HAProxy never sends: the refusal's status.
    #[error(transparent)]
    Refused(#[from] Refusal),
}

impl Violation {
    const fn status(&self) -> StatusCode {
        match self {
            Self::NotHello | Self::SecondHello | Self::Ids { .. } => StatusCode::Invalid,
            Self::NoVersion => StatusCode::BadVersion,
            Self::FrameSize(_) => StatusCode::BadFrameSize,
            Self::Refused(refusal) => refusal.status(),
        }
    }
}

/// The AGENT-DISCONNECT that ends the connection for `violation`, which it logs.
fn disconnect(connection: u64, violation: &Violation) -> AgentDisconnect {
    let status = violation.status();
    tracing::warn!(connection, %violation, status = status.to_u32(), "refusing the connection");
    telemetry::disconnected(Side::Agent, status);
    farewell(status)
}

fn farewell(status: StatusCode) -> AgentDisconnect {
    AgentDisconnect {
        status_code: status.to_u32(),
        message: status.message().to_owned(),
    }
}

/// The frames HAProxy sends, read off the stream.
struct FrameReader<R> {
    io: R,
    buf: BytesMut,
    codec: Codec,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// The next frame; `None` when the stream ends between two frames.
    async fn next(&mut self) -> Result<Option<Box<dyn SpopFrame>>, codec::Error> {
        loop {
            if let Some(frame) = self.codec.decode(&mut self.buf)? {
                return Ok(Some(frame));
            }
            self.buf.reserve(READ_CHUNK);
            if self.io.read_buf(&mut self.buf).await? == 0 {
                return self.codec.decode_eof(&mut self.buf);
            }
        }
    }
}

/// The agent's frames, written to the stream and flushed.
struct FrameWriter<W> {
    io: W,
    buf: BytesMut,
    codec: Codec,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    async fn send(&mut self, frame: Box<dyn SpopFrame>) -> io::Result<()> {
        self.codec.encode(frame, &mut self.buf)?;
        let written = self.io.write_all(&self.buf).await;
        self.buf.clear();
        written?;
        self.io.flush().await
    }
}

/// What a frame after the handshake asks of the agent.
enum Event<'frame> {
    Notify {
        messages: &'frame [Message],
        stream: u64,
        frame: u64,
    },
    Disconnect,
}

/// STREAM-ID and FRAME-ID, by type: 0 and 0 on HAPROXY-HELLO and HAPROXY-DISCONNECT (`SPOE.txt:863-865`, `:964-965`),
/// both set on a NOTIFY (`:942-943`). HAProxy holds the agent's frames to the same rules (`v3.2.0:src/mux_spop.c:2090`,
/// `:2154`, `:2160`) and sends NOTIFYs from stream 1 and frame 1 (`:784`, `:3227`).
fn check_ids(frame: &dyn SpopFrame) -> Result<(), Violation> {
    let kind = *frame.frame_type();
    let metadata = *frame.metadata();
    let (stream, frame) = (metadata.stream_id, metadata.frame_id);
    let allowed = match kind {
        FrameType::Notify => stream != 0 && frame != 0,
        _ => stream == 0 && frame == 0,
    };
    if allowed {
        Ok(())
    } else {
        Err(Violation::Ids {
            kind,
            stream,
            frame,
        })
    }
}

fn event(frame: &dyn SpopFrame) -> Result<Event<'_>, Violation> {
    check_ids(frame)?;
    match *frame.frame_type() {
        FrameType::HaproxyHello => Err(Violation::SecondHello),
        FrameType::HaproxyDisconnect => Ok(Event::Disconnect),
        FrameType::Notify => {
            let metadata = *frame.metadata();
            // `spop` decodes a NOTIFY to a list of messages, so the other payloads never come: they read as no message.
            let messages = match frame.payload() {
                FramePayload::ListOfMessages(messages) => messages,
                _ => &[],
            };
            Ok(Event::Notify {
                messages,
                stream: metadata.stream_id,
                frame: metadata.frame_id,
            })
        }
        // The codec refuses these at their header (`codec::Refusal::FromAgent`): the arm keeps the match whole.
        kind @ (FrameType::AgentHello | FrameType::AgentDisconnect | FrameType::Ack) => {
            Err(Refusal::FromAgent(kind).into())
        }
    }
}

/// The agent's side of the handshake: its AGENT-HELLO, the size both sides hold to, and whether to stop there.
struct Greeting {
    reply: AgentHello,
    size: FrameSize,
    healthcheck: bool,
}

/// Answers HAPROXY-HELLO (`SPOE.txt:860-937`): version `2.0`, `pipelining` whatever HAProxy announced (without it
/// HAProxy keeps one stream at a time, `v3.2.0:src/mux_spop.c:679`, `:715-717`, `:1422-1425`), and the smaller `max-frame-size`.
fn greet(frame: &dyn SpopFrame) -> Result<Greeting, Violation> {
    let hello = frame.as_haproxy_hello().ok_or(Violation::NotHello)?;
    check_ids(frame)?;
    let version = hello.negotiate_version().ok_or(Violation::NoVersion)?;
    let size = FrameSize::MAX.min(FrameSize::try_from(hello.max_frame_size)?);
    Ok(Greeting {
        reply: AgentHello {
            version,
            max_frame_size: size.get(),
            capabilities: vec![FrameCapabilities::Pipelining],
        },
        size,
        healthcheck: hello.healthcheck == Some(true),
    })
}

/// Reads HAPROXY-HELLO and answers it. `Some(size)` when the connection goes on, `None` when it is over: a
/// health check, a violation (answered with AGENT-DISCONNECT) or a stream that ended.
async fn handshake<R, W>(
    connection: u64,
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
) -> io::Result<Option<FrameSize>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let greeting = match reader.next().await {
        Ok(Some(frame)) => greet(&*frame),
        Ok(None) => return Ok(None),
        Err(error) => Err(violation(error)?),
    };
    match greeting {
        Ok(greeting) => {
            writer.send(Box::new(greeting.reply)).await?;
            Ok((!greeting.healthcheck).then_some(greeting.size))
        }
        Err(violation) => {
            writer
                .send(Box::new(disconnect(connection, &violation)))
                .await?;
            Ok(None)
        }
    }
}

/// What to answer a failed read with: a refusal is answered, a transport error ends the connection.
fn violation(error: codec::Error) -> io::Result<Violation> {
    match error {
        codec::Error::Io(error) => Err(error),
        codec::Error::Refused(refusal) => Ok(refusal.into()),
    }
}

/// A NOTIFY, read and submitted: its ACK is ready, or the runtime holds the request.
enum Handled {
    Done(Ack),
    Waiting {
        id: String,
        submitted: Submitted,
        span: tracing::Span,
    },
}

/// Handles one NOTIFY in its span, `notify{id}`, which the runtime's spans of the request are children of (D170).
/// The span's `error` is why the request failed, which keeps its trace (D171).
fn handle<S: Submit>(runtime: &S, messages: &[Message], ids: Ids, target: Target) -> Handled {
    // The id before the span: `EnvFilter` reads the fields of a span when it is entered
    // (`tracing-subscriber-0.3.24:tracing-subscriber/src/filter/env/mod.rs:584-594`), so a filter on the id reaches
    // every event of the NOTIFY and the runtime's spans only if the span has it from the start.
    let id = notify::id(messages, ids);
    let span = tracing::debug_span!("notify", %id, error = tracing::field::Empty);
    let _entered = span.enter();
    match notify::request(messages, ids) {
        // `notify::id` is the request's id; the fuzz target `spoa_notify` checks it.
        Ok(Some(request)) => Handled::Waiting {
            id,
            submitted: runtime.submit(request),
            span: span.clone(),
        },
        Ok(None) => Handled::Done(ack::ack(target, Answer::Ignored)),
        Err(bad) => {
            span.record("error", tracing::field::display(&bad));
            tracing::debug!(connection = ids.connection, %id, %bad, "the NOTIFY is not a request");
            telemetry::error(telemetry::Error::BadNotify);
            Handled::Done(ack::ack(target, Answer::Bad { id: &id }))
        }
    }
}

/// Awaits the runtime's reply to one request and builds its ACK.
///
/// A reply that never comes, because the runtime dropped the job, is [`Failure::Stopped`].
async fn finish(id: String, submitted: Submitted, target: Target) -> Ack {
    let Submitted { reply, location } = submitted;
    match reply.await.unwrap_or(Err(Failure::Stopped)) {
        Ok(summary) => ack::ack(
            target,
            Answer::Verdict {
                id: &id,
                summary: &summary,
                location: &location,
            },
        ),
        Err(failure) => {
            tracing::Span::current().record("error", tracing::field::display(&failure));
            ack::ack(
                target,
                Answer::Failed {
                    id: &id,
                    failure: &failure,
                    location: &location,
                },
            )
        }
    }
}

/// The connection after the handshake: what it reads, what it writes, and the requests the runtime holds.
struct Session<'agent, S, R, W> {
    connection: u64,
    runtime: &'agent S,
    load: &'agent Arc<Load>,
    size: FrameSize,
    max_in_flight: usize,
    shutdown: &'agent CancellationToken,
    /// The budget of the drain, from the moment this connection sees the shutdown signal.
    budget: Duration,
    /// When this connection saw the shutdown signal, if it has.
    draining: Option<Instant>,
    /// How long the connection may go with no frame and nothing in flight (D223).
    idle_timeout: Duration,
    /// When the connection last read a frame or wrote an ACK.
    quiet_since: Instant,
    reader: FrameReader<R>,
    writer: FrameWriter<W>,
    /// One task per request in flight, each ending with its ACK. Dropping the set aborts them.
    tasks: JoinSet<Ack>,
}

/// Whether the connection goes on after a frame.
enum Flow {
    Go,
    Over,
}

impl<S, R, W> Session<'_, S, R, W>
where
    S: Submit,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    /// Serves the connection until it ends. The one task reads a frame, when fewer than `max_in_flight` requests are
    /// in flight, or writes the ACK of the first request to finish: a write that waits for HAProxy to read pauses
    /// reading too (D103).
    ///
    /// After the shutdown signal it does the same, and says goodbye when nothing is in flight and no frame is half
    /// read, or when the budget is spent.
    async fn serve(&mut self) -> io::Result<()> {
        loop {
            if self.draining.is_some() && self.tasks.is_empty() && self.reader.buf.is_empty() {
                return self.stop().await;
            }
            let cut = self.cut_in();
            let idle = self.idle_in();
            // `FrameReader::next` is cancel-safe: `read_buf` appends to `buf`, which outlives the future, and decoding
            // is synchronous, so a read dropped for a finished request loses no byte.
            let frame = select! {
                read = self.reader.next(), if self.tasks.len() < self.max_in_flight => read,
                Some(done) = self.tasks.join_next() => {
                    self.write(done).await?;
                    self.quiet_since = Instant::now();
                    continue;
                }
                () = self.shutdown.cancelled(), if self.draining.is_none() => {
                    self.draining = Some(Instant::now());
                    continue;
                }
                () = elapsed(cut) => return self.stop().await,
                // A frame that is whole in the buffer, or is read by one more poll, as the bound ends is activity,
                // not idleness: `select!` picks at random between this arm and the read (D223).
                () = elapsed(idle) => match timeout(Duration::ZERO, self.reader.next()).await {
                    Ok(read) => read,
                    Err(_) => return self.hang_up().await,
                },
            };
            self.quiet_since = Instant::now();
            let flow = match frame {
                Ok(Some(frame)) => self.frame(frame).await?,
                Ok(None) => return self.answer_rest().await,
                Err(error) => self.refuse(&violation(error)?).await?,
            };
            if matches!(flow, Flow::Over) {
                return Ok(());
            }
        }
    }

    /// How long until the drain's budget leaves only the margin; `None` while there is no drain.
    fn cut_in(&self) -> Option<Duration> {
        let began = self.draining?;
        Some(
            self.budget
                .saturating_sub(DRAIN_MARGIN)
                .saturating_sub(began.elapsed()),
        )
    }

    /// How long until the connection has been idle for `idle_timeout`: `None` while a request is in flight or the
    /// drain runs, which has its own end (D223).
    fn idle_in(&self) -> Option<Duration> {
        if self.draining.is_some() || !self.tasks.is_empty() {
            return None;
        }
        Some(self.idle_timeout.saturating_sub(self.quiet_since.elapsed()))
    }

    /// The connection was idle for too long, a peer that is gone or forgot it: AGENT-DISCONNECT 0 says goodbye, and
    /// the close lingers as in the drain (D223).
    async fn hang_up(&mut self) -> io::Result<()> {
        tracing::debug!(connection = self.connection, "idle: closing the connection");
        telemetry::idle_closed();
        self.end(farewell(StatusCode::None)).await?;
        self.linger(self.budget).await;
        Ok(())
    }

    /// The drain ends the connection: whatever is in flight is dropped, AGENT-DISCONNECT 0 says goodbye
    /// (`SPOE.txt:982-985`), and the close lingers.
    async fn stop(&mut self) -> io::Result<()> {
        self.tasks.shutdown().await;
        telemetry::disconnected(Side::Agent, StatusCode::None);
        self.end(farewell(StatusCode::None)).await?;
        let left = self.draining.map_or(Duration::ZERO, |began| {
            self.budget.saturating_sub(began.elapsed())
        });
        self.linger(left).await;
        Ok(())
    }

    /// A lingering close: closes the write side, so that HAProxy reads the goodbye and the close, and discards what it
    /// sends meanwhile until it closes too, or until the budget is spent. Closing a socket with unread bytes resets
    /// it, and the reset can destroy the goodbye before HAProxy reads it.
    async fn linger(&mut self, left: Duration) {
        let (reader, writer) = (&mut self.reader, &mut self.writer);
        let closing = async {
            writer.io.shutdown().await?;
            loop {
                reader.buf.clear();
                reader.buf.reserve(READ_CHUNK);
                if reader.io.read_buf(&mut reader.buf).await? == 0 {
                    return io::Result::Ok(());
                }
            }
        };
        match timeout(left, closing).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(connection = self.connection, %error, "the lingering close failed");
            }
            Err(_) => tracing::debug!(
                connection = self.connection,
                "HAProxy did not close within the budget"
            ),
        }
    }

    /// The peer stopped sending: answers what is in flight, while the stream takes it.
    async fn answer_rest(&mut self) -> io::Result<()> {
        while let Some(done) = self.tasks.join_next().await {
            self.write(done).await?;
        }
        Ok(())
    }

    async fn write(&mut self, done: Result<Ack, JoinError>) -> io::Result<()> {
        match done {
            Ok(ack) => self.writer.send(Box::new(ack)).await,
            // Only a panic of `finish` ends a task without an ACK, and HAProxy then times that request out.
            Err(error) => {
                tracing::error!(connection = self.connection, %error, "a request's task failed");
                telemetry::error(telemetry::Error::TaskFailed);
                Ok(())
            }
        }
    }

    async fn frame(&mut self, frame: Box<dyn SpopFrame>) -> io::Result<Flow> {
        match event(&*frame) {
            Ok(Event::Notify {
                messages,
                stream,
                frame,
            }) => self.notify(messages, stream, frame).await,
            Ok(Event::Disconnect) => {
                let reason = haproxy_reason(&*frame);
                // A DISCONNECT without a status is counted as SPOE's `unknown error`.
                let status = reason.as_ref().map_or(StatusCode::Unknown, |(status, _)| {
                    StatusCode::from_u32(*status)
                });
                telemetry::disconnected(Side::Haproxy, status);
                // Status 0 is a normal end (`SPOE.txt:964-975`): only another is worth a warning.
                if let Some((status, message)) = reason.filter(|(status, _)| *status != 0) {
                    tracing::warn!(
                        connection = self.connection,
                        status,
                        message,
                        "HAProxy ends the connection"
                    );
                }
                self.end(farewell(StatusCode::None)).await
            }
            Err(violation) => self.refuse(&violation).await,
        }
    }

    /// Submits one NOTIFY: its ACK is written now, or by the task that awaits the runtime's reply.
    async fn notify(&mut self, messages: &[Message], stream: u64, frame: u64) -> io::Result<Flow> {
        let target = Target {
            stream,
            frame,
            max_frame_size: self.size,
        };
        let ids = Ids {
            connection: self.connection,
            stream,
            frame,
        };
        match handle(self.runtime, messages, ids, target) {
            Handled::Done(ack) => self.writer.send(Box::new(ack)).await?,
            Handled::Waiting {
                id,
                submitted,
                span,
            } => {
                let held = self.load.request();
                self.tasks.spawn(
                    async move {
                        let _held = held;
                        finish(id, submitted, target).await
                    }
                    .instrument(span),
                );
            }
        }
        Ok(Flow::Go)
    }

    async fn refuse(&mut self, violation: &Violation) -> io::Result<Flow> {
        self.end(disconnect(self.connection, violation)).await
    }

    /// Sends the connection's last frame (`SPOE.txt:982-985`), whatever is in flight: the tasks are aborted when the
    /// session is dropped.
    async fn end(&mut self, last: AgentDisconnect) -> io::Result<Flow> {
        self.writer.send(Box::new(last)).await?;
        Ok(Flow::Over)
    }
}

/// Waits `after`, or for ever when there is none.
async fn elapsed(after: Option<Duration>) {
    match after {
        Some(after) => sleep(after).await,
        None => std::future::pending().await,
    }
}

/// HAProxy's reason for ending the connection: its status and message (`SPOE.txt:964-975`).
fn haproxy_reason(frame: &dyn SpopFrame) -> Option<(u32, String)> {
    let FramePayload::KVList(items) = frame.payload() else {
        return None;
    };
    let Some(TypedData::UInt32(status)) = items.get("status-code") else {
        return None;
    };
    let message = match items.get("message") {
        Some(TypedData::String(message)) => message.clone(),
        _ => String::new(),
    };
    Some((*status, message))
}

async fn run<IO, S>(
    io: IO,
    connection: u64,
    runtime: &S,
    load: &Arc<Load>,
    limits: Limits,
    shutdown: &CancellationToken,
    budget: Duration,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: Submit,
{
    let (read, write_half) = tokio::io::split(io);
    // `spop` keeps no connection state: each half holds its size itself (D98). Until the handshake, a frame is held to
    // what a HAPROXY-HELLO takes, so that a peer that has said nothing yet holds no megabyte (D223).
    let before = Codec::new(FrameSize::HELLO);
    let mut reader = FrameReader {
        io: read,
        buf: BytesMut::new(),
        codec: before,
    };
    let mut writer = FrameWriter {
        io: write_half,
        buf: BytesMut::new(),
        codec: before,
    };
    let Ok(shaken) = timeout(
        limits.handshake_timeout,
        handshake(connection, &mut reader, &mut writer),
    )
    .await
    else {
        return late(connection, &mut writer).await;
    };
    let Some(size) = shaken? else {
        return Ok(());
    };
    reader.codec = Codec::new(size);
    writer.codec = Codec::new(size);
    Session {
        connection,
        runtime,
        load,
        size,
        max_in_flight: limits.max_in_flight.get(),
        shutdown,
        budget,
        draining: None,
        idle_timeout: limits.idle_timeout,
        quiet_since: Instant::now(),
        reader,
        writer,
        tasks: JoinSet::new(),
    }
    .serve()
    .await
}

/// The handshake did not finish in time: AGENT-DISCONNECT 2, to a peer that may not read it (D223).
async fn late<W: AsyncWrite + Unpin>(
    connection: u64,
    writer: &mut FrameWriter<W>,
) -> io::Result<()> {
    tracing::debug!(connection, "no HAPROXY-HELLO in time");
    telemetry::disconnected(Side::Agent, StatusCode::Timeout);
    writer.send(Box::new(farewell(StatusCode::Timeout))).await
}

/// A peer that went away is not an error to report.
fn quiet(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        other => other,
    }
}

/// Serves one HAProxy connection on `io` until it ends: `connection` is the agent's number for it (D100), `limits`
/// bound it, and `load` counts its requests (D162). When `shutdown` is cancelled, a
/// connection past its handshake goes on answering NOTIFYs, and sends AGENT-DISCONNECT 0 as soon as nothing is in
/// flight and no frame is half read, or [`DRAIN_MARGIN`] before `budget` has passed since it saw the signal, answering
/// nothing more; it then closes its write side and reads until HAProxy closes, for the rest of the budget at most. The
/// caller bounds the whole by dropping the future.
///
/// It returns `Ok` when the connection ended as the protocol says, including AGENT-DISCONNECT for a violation, and
/// when the peer closed or reset it; the NOTIFYs still in flight when the peer closes are answered while the stream
/// takes them.
///
/// # Errors
///
/// An I/O error of the transport that is not the peer going away.
pub async fn serve<IO, S>(
    io: IO,
    connection: u64,
    runtime: &S,
    load: &Arc<Load>,
    limits: Limits,
    shutdown: &CancellationToken,
    budget: Duration,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: Submit,
{
    let span = tracing::debug_span!("spoe_connection", connection);
    quiet(
        run(io, connection, runtime, load, limits, shutdown, budget)
            .instrument(span)
            .await,
    )
}

#[cfg(test)]
pub(crate) mod tests;
