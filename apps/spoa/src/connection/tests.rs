// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The connection against HAProxy's frames, built by the spec's encoders and read by its readers (D28), over an
//! in-memory stream. A stand-in for the runtime completes each reply when the test says so: nothing waits on a clock.

use std::pin::Pin;
use std::task::{Context, Poll};

use foulwaf_runtime::{Location, Reply, Summary};
use tokio::io::{DuplexStream, ReadBuf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::*;
use crate::spec::{
    self, AgentDisconnect as Disconnected, AgentHello as Hello, Data, FIN, HAPROXY_DISCONNECT,
    HAPROXY_HELLO, Message as Spec, NOTIFY, Value,
};
use crate::telemetry::tests::{recorded, sample};
use crate::testlog::capture;

pub(crate) type Sent = (Request, oneshot::Sender<Result<Summary, Failure>>);

/// The runtime of these tests: every request goes to the test, with the sender of its reply. Its client is in the
/// autonomous system of the number of its port, and nowhere without one.
pub(crate) struct Fake(pub(crate) UnboundedSender<Sent>);

impl Submit for Fake {
    fn submit(&self, request: Request) -> Submitted {
        // In the spans the runtime's work for the request is in.
        tracing::debug!(id = %request.id, "submitted");
        let location = Location {
            asn: Some(request.client_port.into()).filter(|port| *port > 0),
            ..Location::default()
        };
        let (sender, reply): (_, Reply) = oneshot::channel();
        self.0.send((request, sender)).expect("the test listens");
        Submitted { reply, location }
    }
}

/// HAProxy's end of the stream.
pub(crate) struct Peer<S = DuplexStream> {
    pub(crate) io: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    pub(crate) async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("the agent reads");
    }

    /// One whole frame, with its length prefix.
    pub(crate) async fn frame(&mut self) -> Vec<u8> {
        let mut length = [0; 4];
        self.io.read_exact(&mut length).await.expect("a frame");
        let rest = usize::try_from(u32::from_be_bytes(length)).expect("fits");
        let mut body = vec![0; rest];
        self.io.read_exact(&mut body).await.expect("a whole frame");
        [length.as_slice(), &body].concat()
    }

    /// The agent has nothing more to say and has closed the stream.
    pub(crate) async fn closed(&mut self) {
        let mut rest = Vec::new();
        self.io
            .read_to_end(&mut rest)
            .await
            .expect("reads to the end");
        assert!(rest.is_empty(), "no more frames: {rest:?}");
    }

    /// A HAPROXY-HELLO of `hello`, and the AGENT-HELLO it gets.
    async fn hello(&mut self, hello: &spec::Hello<'_>) -> Hello {
        self.send(&spec::haproxy_hello(hello)).await;
        spec::agent_hello(&self.frame().await)
    }

    /// The handshake HAProxy 3.2 opens with.
    pub(crate) async fn handshake(&mut self) {
        self.hello(&spec::Hello::default()).await;
    }

    async fn ack(&mut self) -> spec::Ack {
        spec::ack(&self.frame().await)
    }

    async fn disconnect(&mut self) -> Disconnected {
        spec::agent_disconnect(&self.frame().await)
    }

    /// The agent has refused with `status`, and closes.
    async fn refused(&mut self, status: u32) {
        let disconnect = self.disconnect().await;
        assert_eq!(disconnect.status_code, status);
        assert_eq!(
            disconnect.message,
            StatusCode::from_u32(status).message(),
            "HAProxy's reason for the status"
        );
        self.closed().await;
    }
}

/// Runs `script` as HAProxy against `serve` with at most `max_in_flight` requests in flight, until the connection
/// ends, which the script's end causes at the latest: its peer is dropped.
async fn with_agent<T>(
    max_in_flight: usize,
    script: impl AsyncFnOnce(Peer, UnboundedReceiver<Sent>) -> T,
) -> (io::Result<()>, T) {
    with_agent_until(max_in_flight, &CancellationToken::new(), BUDGET, script).await
}

/// Like [`with_agent`], with the `shutdown` signal the script may cancel, and the drain's `budget`.
async fn with_agent_until<T>(
    max_in_flight: usize,
    shutdown: &CancellationToken,
    budget: Duration,
    script: impl AsyncFnOnce(Peer, UnboundedReceiver<Sent>) -> T,
) -> (io::Result<()>, T) {
    let load = Arc::new(Load::default());
    with_agent_counted(max_in_flight, shutdown, budget, &load, script).await
}

/// Like [`with_agent_until`], with the `load` the connection counts its requests in.
async fn with_agent_counted<T>(
    max_in_flight: usize,
    shutdown: &CancellationToken,
    budget: Duration,
    load: &Arc<Load>,
    script: impl AsyncFnOnce(Peer, UnboundedReceiver<Sent>) -> T,
) -> (io::Result<()>, T) {
    with_bounds(limits(max_in_flight), shutdown, budget, load, script).await
}

/// Like [`with_agent_counted`], with the connection's `limits` as they are.
async fn with_bounds<T>(
    limits: Limits,
    shutdown: &CancellationToken,
    budget: Duration,
    load: &Arc<Load>,
    script: impl AsyncFnOnce(Peer, UnboundedReceiver<Sent>) -> T,
) -> (io::Result<()>, T) {
    let (agent, io) = duplex();
    let (sent, requests) = unbounded_channel();
    let runtime = Fake(sent);
    within(async {
        tokio::join!(
            serve(agent, 7, &runtime, load, limits, shutdown, budget),
            script(Peer { io }, requests)
        )
    })
    .await
}

/// The bounds of a test that does not care about the timeouts: far over the 30 s `within` allows.
pub(crate) fn limits(max_in_flight: usize) -> Limits {
    Limits {
        max_in_flight: NonZeroUsize::new(max_in_flight).expect("one or more"),
        handshake_timeout: Duration::from_secs(3600),
        idle_timeout: Duration::from_secs(3600),
    }
}

/// The drain's budget where a test does not care, long enough never to be reached by a test that works.
const BUDGET: Duration = Duration::from_secs(3600);

/// Fails the test that hangs, instead of hanging it: no test waits this long unless a connection is stuck.
pub(crate) async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .expect("the connection hung")
}

/// Lets every task that can run, run: the tests are on one thread, so what has not happened after this will not.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

const HEADERS: [(&[u8], &[u8]); 1] = [(b"host", b"example.com")];

/// A NOTIFY of a `coraza-req` with `id`, on `stream` and `frame`.
fn coraza_req(stream: u64, frame: u64, id: &str) -> Vec<u8> {
    let headers = spec::hdrs_bin(&HEADERS);
    spec::notify(
        stream,
        frame,
        &[Spec {
            name: "coraza-req",
            args: vec![
                ("id", Data::String(id.as_bytes())),
                ("headers", Data::Binary(&headers)),
            ],
        }],
    )
}

fn hello_with_ids(stream: u64, frame: u64) -> Vec<u8> {
    let payload = spec::kv_list(&[
        ("supported-versions", Data::String(b"2.0")),
        ("max-frame-size", Data::Uint32(16380)),
        ("capabilities", Data::String(b"pipelining")),
    ]);
    spec::frame(HAPROXY_HELLO, FIN, stream, frame, &payload)
}

fn disconnect_with_ids(stream: u64, frame: u64) -> Vec<u8> {
    let payload = spec::kv_list(&[
        ("status-code", Data::Uint32(0)),
        ("message", Data::String(b"normal")),
    ]);
    spec::frame(HAPROXY_DISCONNECT, FIN, stream, frame, &payload)
}

fn int(ack: &spec::Ack, name: &str) -> Option<i64> {
    ack.vars
        .iter()
        .find(|var| var.name == name)
        .map(|var| match var.value {
            Value::Int(value) => value,
            Value::Text(_) => panic!("`{name}` is an integer"),
        })
}

fn pipelining() -> Hello {
    Hello {
        version: "2.0".to_owned(),
        max_frame_size: 16380,
        capabilities: "pipelining".to_owned(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_first_frame_that_is_not_hello() {
    let ((), metrics) = recorded(async |_| {
        let (result, ()) = with_agent(20, async |mut peer, _| {
            peer.send(&coraza_req(1, 1, "")).await;
            peer.refused(4).await;
        })
        .await;
        result.expect("a refusal is the protocol");
        let (result, ()) = with_agent(20, async |mut peer, _| {
            peer.send(&spec::haproxy_disconnect(0, "normal")).await;
            peer.refused(4).await;
        })
        .await;
        result.expect("a refusal is the protocol");
    })
    .await;
    let refused = r#"foulwaf_spoe_disconnects_total{side="agent",status="4"}"#;
    assert_eq!(sample(&metrics, refused), Some(2.0), "{metrics}");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_answers_a_health_check_and_closes() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        let check = spec::Hello {
            engine_id: None,
            healthcheck: Some(true),
            ..spec::Hello::default()
        };
        assert_eq!(peer.hello(&check).await, pipelining());
        peer.closed().await;
    })
    .await;
    result.expect("a health check is a whole connection");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_serves_a_hello_that_says_healthcheck_false() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        let hello = spec::Hello {
            healthcheck: Some(false),
            ..spec::Hello::default()
        };
        peer.hello(&hello).await;
        peer.send(&coraza_req(1, 1, "a")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_negotiates_the_smaller_max_frame_size() {
    // HAProxy's `tune.bufsize - 4`, the smallest, ours (1 MiB), and above it.
    for (haproxy, agreed) in [
        (16380, 16380),
        (256, 256),
        (1_048_576, 1_048_576),
        (1_048_577, 1_048_576),
        (u32::MAX, 1_048_576),
    ] {
        let (result, ()) = with_agent(20, async |mut peer, _| {
            let hello = spec::Hello {
                max_frame_size: haproxy,
                ..spec::Hello::default()
            };
            let reply = peer.hello(&hello).await;
            assert_eq!(
                reply,
                Hello {
                    max_frame_size: agreed,
                    ..pipelining()
                }
            );
        })
        .await;
        result.expect("closed by the peer");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connection_serves_a_hello_without_pipelining() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        let hello = spec::Hello {
            capabilities: "",
            ..spec::Hello::default()
        };
        assert_eq!(peer.hello(&hello).await, pipelining());
        peer.send(&coraza_req(1, 1, "a")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_hello_with_no_version_it_speaks() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        let hello = spec::Hello {
            supported_versions: "1.0",
            ..spec::Hello::default()
        };
        peer.send(&spec::haproxy_hello(&hello)).await;
        peer.refused(8).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_hello_with_a_max_frame_size_under_the_minimum() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        let hello = spec::Hello {
            max_frame_size: 255,
            ..spec::Hello::default()
        };
        peer.send(&spec::haproxy_hello(&hello)).await;
        peer.refused(9).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_holds_frames_to_the_negotiated_size() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        let hello = spec::Hello {
            max_frame_size: 256,
            ..spec::Hello::default()
        };
        peer.hello(&hello).await;
        let long = [b'x'; 300];
        let frame = spec::notify(
            1,
            1,
            &[Spec {
                name: "other",
                args: vec![("a", Data::String(&long))],
            }],
        );
        peer.send(&frame).await;
        peer.refused(9).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_notify_with_stream_or_frame_id_zero() {
    for (stream, frame) in [(0, 1), (1, 0), (0, 0)] {
        let (result, ()) = with_agent(20, async |mut peer, mut requests| {
            peer.handshake().await;
            peer.send(&coraza_req(stream, frame, "")).await;
            peer.refused(4).await;
            assert!(requests.try_recv().is_err(), "nothing was submitted");
        })
        .await;
        result.expect("a refusal is the protocol");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_second_hello() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        peer.handshake().await;
        peer.send(&spec::haproxy_hello(&spec::Hello::default()))
            .await;
        peer.refused(4).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_ids_on_a_hello_or_a_disconnect() {
    for (stream, frame) in [(1, 0), (0, 1), (1, 1)] {
        let (result, ()) = with_agent(20, async |mut peer, _| {
            peer.send(&hello_with_ids(stream, frame)).await;
            peer.refused(4).await;
        })
        .await;
        result.expect("a refusal is the protocol");
        let (result, ()) = with_agent(20, async |mut peer, _| {
            peer.handshake().await;
            peer.send(&disconnect_with_ids(stream, frame)).await;
            peer.refused(4).await;
        })
        .await;
        result.expect("a refusal is the protocol");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connection_answers_haproxy_disconnect_with_status_0_and_closes() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        peer.handshake().await;
        peer.send(&spec::haproxy_disconnect(0, "normal")).await;
        let disconnect = peer.disconnect().await;
        assert_eq!(
            disconnect,
            Disconnected {
                status_code: 0,
                message: "normal".to_owned()
            }
        );
        peer.closed().await;
    })
    .await;
    result.expect("a disconnect is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_counts_haproxys_disconnect_and_warns_only_of_an_abnormal_one() {
    let (log, _guard) = capture();
    let ((), metrics) = recorded(async |_| {
        for (status, message) in [(0, "normal"), (2, "timeout")] {
            let (result, ()) = with_agent(20, async |mut peer, _| {
                peer.handshake().await;
                peer.send(&spec::haproxy_disconnect(status, message)).await;
                peer.disconnect().await;
                peer.closed().await;
            })
            .await;
            result.expect("a disconnect is the protocol");
        }
    })
    .await;
    let warnings = log.text().matches("HAProxy ends the connection").count();
    assert_eq!(warnings, 1, "{}", log.text());
    assert!(log.text().contains("timeout"), "{}", log.text());
    for status in [0, 2] {
        let series =
            format!(r#"foulwaf_spoe_disconnects_total{{side="haproxy",status="{status}"}}"#);
        assert_eq!(sample(&metrics, &series), Some(1.0), "{metrics}");
    }
    // The agent's answer to HAProxy's disconnect is not one of its own.
    assert!(!metrics.contains(r#"side="agent""#), "{metrics}");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_closes_quietly_when_the_stream_ends() {
    // Before any frame, after the handshake, and between two frames.
    let (result, ()) = with_agent(20, async |peer, _| drop(peer)).await;
    result.expect("a quiet close");
    let (result, ()) = with_agent(20, async |mut peer, _| {
        peer.handshake().await;
    })
    .await;
    result.expect("a quiet close");
    let (result, ()) = with_agent(20, async |mut peer, _| {
        peer.handshake().await;
        peer.send(&ignored(1)).await;
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("a quiet close");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_stream_that_ends_inside_a_frame() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        peer.handshake().await;
        let frame = coraza_req(1, 1, "");
        peer.send(frame.get(..6).expect("a long frame")).await;
        peer.io.shutdown().await.expect("closes its end");
        peer.refused(4).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_answers_a_refused_frame_with_its_status() {
    let header = |kind: u8, flags: u32| spec::frame(kind, flags, 1, 1, &[]);
    let cases = [
        // Over the limit: 9.
        (vec![0xff, 0xff, 0xff, 0xff], 9),
        // No FIN: 10.
        (header(NOTIFY, 0), 10),
        // An unknown type, and reserved flags: 4.
        (header(77, FIN), 4),
        (header(NOTIFY, FIN | 4), 4),
    ];
    for (bytes, status) in cases {
        let (result, ()) = with_agent(20, async |mut peer, _| {
            peer.handshake().await;
            peer.send(&bytes).await;
            peer.refused(status).await;
        })
        .await;
        result.expect("a refusal is the protocol");
    }
}

#[test]
fn connection_refuses_a_frame_of_a_type_only_an_agent_sends() {
    // The codec refuses these at their header, so no decoded frame is one: `spop`'s own ACK stands in.
    let violation = event(&spop::frames::Ack::new(0, 0)).err().expect("refused");
    assert!(matches!(
        violation,
        Violation::Refused(Refusal::FromAgent(FrameType::Ack))
    ));
    assert_eq!(violation.status(), StatusCode::Invalid);
}

/// A stream that panics when it is read again after it has said end of stream: a loop that does so spins, as a socket
/// at its end answers at once, for ever.
struct OnceAtEnd {
    inner: DuplexStream,
    ended: bool,
}

impl AsyncRead for OnceAtEnd {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.ended, "a read after the end of the stream");
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            self.ended = true;
        }
        polled
    }
}

impl AsyncWrite for OnceAtEnd {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The agent's end, which must not be read again at its end, and HAProxy's.
fn duplex() -> (OnceAtEnd, DuplexStream) {
    let (agent, io) = tokio::io::duplex(1 << 20);
    (
        OnceAtEnd {
            inner: agent,
            ended: false,
        },
        io,
    )
}

/// A stream that gives `input`, then fails or waits, and whose writes fail: the transport errors the in-memory stream
/// cannot make.
struct Broken {
    input: Vec<u8>,
    /// What a read fails with once `input` is read; `None`: it waits for ever.
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
}

impl AsyncRead for Broken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.input.is_empty() {
            return match self.read_error {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => Poll::Pending,
            };
        }
        let take = self.input.len().min(buf.remaining());
        let rest = self.input.split_off(take);
        buf.put_slice(&std::mem::replace(&mut self.input, rest));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Broken {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.write_error {
            Some(kind) => Poll::Ready(Err(kind.into())),
            None => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn serve_broken(stream: Broken) -> io::Result<()> {
    let (sent, _requests) = unbounded_channel();
    within(serve(
        stream,
        7,
        &Fake(sent),
        &Arc::default(),
        limits(1),
        &CancellationToken::new(),
        BUDGET,
    ))
    .await
}

/// What a transport error does to a connection: the peer going away is a quiet close, anything else is reported.
async fn assert_reported_unless_the_peer_went_away(stream: impl Fn(io::ErrorKind) -> Broken) {
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::BrokenPipe,
    ] {
        serve_broken(stream(kind)).await.expect("a quiet close");
    }
    let error = serve_broken(stream(io::ErrorKind::PermissionDenied))
        .await
        .expect_err("reported");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

fn hello() -> Vec<u8> {
    spec::haproxy_hello(&spec::Hello::default())
}

#[tokio::test(flavor = "current_thread")]
async fn connection_closes_quietly_when_a_read_fails_because_the_peer_went_away_and_reports_any_other()
 {
    // Before the handshake, and after it.
    for input in [Vec::new(), hello()] {
        assert_reported_unless_the_peer_went_away(|kind| Broken {
            input: input.clone(),
            read_error: Some(kind),
            write_error: None,
        })
        .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connection_ends_when_a_write_fails_while_the_peer_is_silent() {
    // The AGENT-HELLO, and an ACK after it; the peer then sends nothing, and never closes.
    let ignored = spec::notify(
        1,
        1,
        &[Spec {
            name: "other",
            args: vec![],
        }],
    );
    for input in [hello(), [hello(), ignored].concat()] {
        assert_reported_unless_the_peer_went_away(|kind| Broken {
            input: input.clone(),
            read_error: None,
            write_error: Some(kind),
        })
        .await;
    }
}

/// As `testlog::capture`, down to `debug`, with a line at each span's close, which the agent's own subscriber does not
/// write: it shows how long each span lives.
fn capture_spans() -> (crate::testlog::Log, tracing::subscriber::DefaultGuard) {
    crate::testlog::ask_every_subscriber();
    let log = crate::testlog::Log::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .finish();
    (log, tracing::subscriber::set_default(subscriber))
}

/// D170: a request is submitted in its span, `notify{id}`, in its connection's, and the span closes when its ACK
/// is built; not one line at `info` or above (D32).
#[tokio::test(flavor = "current_thread")]
async fn a_request_is_submitted_in_its_notify_span() {
    let (log, _guard) = capture_spans();
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "abc")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        assert!(
            !log.text().contains("notify{id=abc}: close"),
            "open while in flight"
        );
        reply.send(Ok(Summary::default())).expect("awaited");
        peer.ack().await;
    })
    .await;
    result.expect("closed by the peer");
    let text = log.text();
    assert!(
        text.contains("spoe_connection{connection=7}:notify{id=abc}: foulwaf_spoa::connection::tests: submitted"),
        "{text}"
    );
    assert!(
        text.contains(
            "spoe_connection{connection=7}:notify{id=abc}: foulwaf_spoa::connection: close"
        ),
        "{text}"
    );
    assert!(
        text.contains("spoe_connection{connection=7}: foulwaf_spoa::connection: close"),
        "{text}"
    );
    assert!(
        text.lines()
            .all(|line| line.contains(" DEBUG ") || line.contains(" TRACE ")),
        "{text}"
    );
}

/// D249: a verdict, a failure and a job the runtime dropped are each answered with the location of their own request.
#[tokio::test]
async fn every_reply_says_where_its_client_is() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        let headers = spec::hdrs_bin(&HEADERS);
        for (stream, port) in [(1, 64_496), (2, 64_497), (3, 64_498)] {
            let args = vec![
                ("src-port", Data::Int64(port)),
                ("headers", Data::Binary(&headers)),
            ];
            let name = "coraza-req";
            peer.send(&spec::notify(stream, 1, &[Spec { name, args }]))
                .await;
            let (_, reply) = requests.recv().await.expect("submitted");
            match stream {
                1 => reply.send(Ok(Summary::default())).expect("awaited"),
                2 => reply.send(Err(Failure::QueueFull)).expect("awaited"),
                _ => drop(reply),
            }
            let ack = peer.ack().await;
            assert_eq!(int(&ack, "geo_asn"), Some(port));
            assert_eq!(int(&ack, "error").is_some(), stream > 1);
        }
    })
    .await;
    result.expect("closed by the peer");
}

/// D171: a failed request says why in its span's `error`, which keeps its trace.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_request_says_why_in_its_notify_span() {
    let (log, _guard) = capture_spans();
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "abc")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Err(Failure::QueueFull)).expect("awaited");
        peer.ack().await;
    })
    .await;
    result.expect("closed by the peer");
    let text = log.text();
    assert!(
        text.contains(&format!(
            "notify{{id=abc error={}}}: foulwaf_spoa::connection: close",
            Failure::QueueFull
        )),
        "{text}"
    );
}

/// D170: a directive on the id keeps what the agent says in the span of a NOTIFY before it reads the request, a NOTIFY
/// that is not a request included, and nothing of another id: `EnvFilter` reads the fields of a span when it is entered
/// (`tracing-subscriber-0.3.24:tracing-subscriber/src/filter/env/mod.rs:584-594`), so the span has its id from the start.
#[tokio::test(flavor = "current_thread")]
async fn a_directive_on_the_id_keeps_what_the_notify_span_says_before_its_request_is_read() {
    crate::testlog::ask_every_subscriber();
    let log = crate::testlog::Log::default();
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_regex(false)
        .parse("warn,[notify{id=bad}]=debug")
        .expect("a valid filter");
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_env_filter(filter)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // A `coraza-req` with no `headers` is not a request (D99).
    let without_headers = |frame, id: &str| {
        spec::notify(
            1,
            frame,
            &[Spec {
                name: "coraza-req",
                args: vec![("id", Data::String(id.as_bytes()))],
            }],
        )
    };
    let (result, ()) = with_agent(20, async |mut peer, _requests| {
        peer.handshake().await;
        for (frame, id) in [(1, "other"), (2, "bad")] {
            peer.send(&without_headers(frame, id)).await;
            peer.ack().await;
        }
    })
    .await;
    result.expect("closed by the peer");
    let text = log.text();
    let said: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("the NOTIFY is not a request"))
        .collect();
    assert!(
        matches!(said.as_slice(), [line] if line.contains("notify{id=bad ")),
        "{text}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pipelined_acks_come_back_out_of_order() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "slow")).await;
        peer.send(&coraza_req(2, 1, "")).await;
        // Both are in the runtime's hands before either is answered.
        let (slow, slow_reply) = requests.recv().await.expect("submitted");
        let (fast, fast_reply) = requests.recv().await.expect("submitted");
        assert_eq!(slow.id, "slow");
        assert_eq!(fast.id, "7-2-1", "the connection, stream and frame, D100");

        let summary = Summary {
            anomaly_score: 5,
            ..Summary::default()
        };
        fast_reply.send(Ok(summary)).expect("awaited");
        let first = peer.ack().await;
        assert_eq!((first.stream_id, first.frame_id), (2, 1));
        assert_eq!(int(&first, "anomaly_score"), Some(5));

        slow_reply.send(Ok(Summary::default())).expect("awaited");
        let second = peer.ack().await;
        assert_eq!((second.stream_id, second.frame_id), (1, 1));
        assert_eq!(int(&second, "anomaly_score"), Some(0));
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_request_does_not_close_the_connection() {
    let (result, metrics) = recorded(async |_| {
        with_agent(20, async |mut peer, mut requests| {
            peer.handshake().await;

            // The runtime's failure.
            peer.send(&coraza_req(1, 1, "")).await;
            let (_, reply) = requests.recv().await.expect("submitted");
            reply.send(Err(Failure::QueueFull)).expect("awaited");
            assert_eq!(int(&peer.ack().await, "error"), Some(2001));

            // A job the runtime dropped.
            peer.send(&coraza_req(2, 1, "")).await;
            drop(requests.recv().await.expect("submitted"));
            assert_eq!(int(&peer.ack().await, "error"), Some(2007));

            // A NOTIFY that is not a request: never submitted.
            peer.send(&spec::notify(
                3,
                1,
                &[Spec {
                    name: "coraza-req",
                    args: vec![],
                }],
            ))
            .await;
            assert_eq!(int(&peer.ack().await, "error"), Some(2008));

            // A NOTIFY the agent ignores: an ACK with no action.
            peer.send(&spec::notify(
                4,
                1,
                &[Spec {
                    name: "other",
                    args: vec![],
                }],
            ))
            .await;
            let ignored = peer.ack().await;
            assert_eq!((ignored.stream_id, ignored.frame_id), (4, 1));
            assert_eq!(ignored.vars, vec![]);

            // And the connection serves the next request.
            peer.send(&coraza_req(5, 1, "")).await;
            let (_, reply) = requests.recv().await.expect("submitted");
            reply.send(Ok(Summary::default())).expect("awaited");
            let verdict = peer.ack().await;
            assert_eq!(verdict.stream_id, 5);
            assert_eq!(int(&verdict, "error"), None);
            assert!(requests.try_recv().is_err(), "only two reached the runtime");
        })
        .await
    })
    .await;
    result.0.expect("closed by the peer");
    let bad = r#"foulwaf_errors_total{kind="bad_notify"}"#;
    assert_eq!(sample(&metrics, bad), Some(1.0), "{metrics}");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_stops_reading_at_the_in_flight_bound_and_resumes() {
    let load = Arc::new(Load::default());
    let in_flight = async || {
        let ((), metrics) = recorded(async |_| load.publish()).await;
        sample(&metrics, "foulwaf_spoe_in_flight")
    };
    let shutdown = CancellationToken::new();
    let script = async |mut peer: Peer, mut requests: UnboundedReceiver<Sent>| {
        peer.handshake().await;
        for stream in 1..=3 {
            peer.send(&coraza_req(stream, 1, "")).await;
        }
        let (_, first) = requests.recv().await.expect("submitted");
        let (_, second) = requests.recv().await.expect("submitted");
        settle().await;
        assert_eq!(requests.try_recv().err(), Some(TryRecvError::Empty));
        assert_eq!(in_flight().await, Some(2.0));

        // The first ACK frees a slot, and the third frame is read.
        first.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        let (third, third_reply) = requests.recv().await.expect("submitted");
        assert_eq!(third.id, "7-3-1");

        // Each of the three is answered, in the order they finish.
        third_reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 3);
        second.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 2);
        assert_eq!(in_flight().await, Some(0.0));
    };
    let (result, ()) = with_agent_counted(2, &shutdown, BUDGET, &load, script).await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_answers_what_is_in_flight_when_the_peer_stops_sending() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        peer.io.shutdown().await.expect("closes its end");
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        peer.closed().await;
    })
    .await;
    result.expect("the connection ended with its last ACK");
}

/// The future of `serve` is `Send`, so that the app can spawn it (D103).
#[test]
fn connection_serve_is_send() {
    fn spawnable<F: Future + Send>(_: &F) {}
    let (agent, _) = tokio::io::duplex(1);
    let (sent, _) = unbounded_channel();
    let runtime = Fake(sent);
    spawnable(&serve(
        agent,
        0,
        &runtime,
        &Arc::default(),
        limits(1),
        &CancellationToken::new(),
        BUDGET,
    ));
}

impl Peer {
    /// HAProxy has nothing to read: the agent has written nothing it has not read.
    fn nothing_to_read(&mut self) -> bool {
        let mut byte = [0; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let waker = std::task::Waker::noop();
        let poll = Pin::new(&mut self.io).poll_read(&mut Context::from_waker(waker), &mut buf);
        poll.is_pending()
    }
}

/// The NOTIFY the agent ignores: it answers at once, with no variable.
fn ignored(stream: u64) -> Vec<u8> {
    spec::notify(
        stream,
        1,
        &[Spec {
            name: "other",
            args: vec![],
        }],
    )
}

#[tokio::test(flavor = "current_thread")]
async fn connection_serves_a_notify_sent_in_the_write_of_the_hello() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.send(&[hello(), coraza_req(1, 1, "")].concat()).await;
        assert_eq!(spec::agent_hello(&peer.frame().await), pipelining());
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_holds_a_notify_sent_with_the_hello_to_the_negotiated_size() {
    let (result, ()) = with_agent(20, async |mut peer, _| {
        let small = spec::Hello {
            max_frame_size: 256,
            ..spec::Hello::default()
        };
        let long = [b'x'; 300];
        let notify = spec::notify(
            1,
            1,
            &[Spec {
                name: "other",
                args: vec![("a", Data::String(&long))],
            }],
        );
        peer.send(&[spec::haproxy_hello(&small), notify].concat())
            .await;
        assert_eq!(spec::agent_hello(&peer.frame().await).max_frame_size, 256);
        peer.refused(9).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_with_one_request_in_flight_reads_the_next_when_it_is_answered() {
    let (result, ()) = with_agent(1, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        peer.send(&coraza_req(2, 1, "")).await;
        let (_, first) = requests.recv().await.expect("submitted");
        settle().await;
        assert_eq!(requests.try_recv().err(), Some(TryRecvError::Empty));

        first.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        let (_, second) = requests.recv().await.expect("submitted");
        second.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 2);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_reads_no_frame_past_the_in_flight_bound() {
    let (result, ()) = with_agent(1, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        // A frame the agent refuses, behind a request that holds the only slot.
        peer.send(&hello()).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        settle().await;
        assert!(peer.nothing_to_read(), "the second frame is not read yet");

        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        peer.refused(4).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_ends_with_its_refusal_whatever_is_in_flight() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        peer.send(&coraza_req(2, 1, "")).await;
        let (_, first) = requests.recv().await.expect("submitted");
        let (_, second) = requests.recv().await.expect("submitted");
        peer.send(&hello()).await;

        // AGENT-DISCONNECT is the last frame, and the connection ends without the runtime's replies.
        peer.refused(4).await;
        assert!(first.send(Ok(Summary::default())).is_err(), "no one awaits");
        assert!(
            second.send(Ok(Summary::default())).is_err(),
            "no one awaits"
        );
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_ends_with_haproxys_disconnect_whatever_is_in_flight() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        peer.send(&spec::haproxy_disconnect(1, "timeout")).await;

        let disconnect = peer.disconnect().await;
        assert_eq!(disconnect.status_code, 0);
        peer.closed().await;
        assert!(reply.send(Ok(Summary::default())).is_err(), "no one awaits");
    })
    .await;
    result.expect("a disconnect is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_answers_an_ignored_notify_while_another_request_is_in_flight() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        peer.send(&ignored(2)).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        assert_eq!(peer.ack().await.stream_id, 2);
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_dropped_aborts_the_requests_in_flight() {
    let (agent, io) = tokio::io::duplex(1 << 20);
    let (sent, mut requests) = unbounded_channel();
    let runtime = Fake(sent);
    let mut peer = Peer { io };
    let shutdown = CancellationToken::new();
    let load = Arc::default();
    let serving = serve(agent, 7, &runtime, &load, limits(1), &shutdown, BUDGET);
    let script = async {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply
    };
    // The select drops `serving`, as a shutdown of the app does.
    let reply = within(async {
        select! {
            _ = serving => panic!("the connection has no reason to end"),
            reply = script => reply,
        }
    })
    .await;
    settle().await;
    assert!(reply.is_closed(), "the task that awaited the reply is gone");
}

#[test]
fn connection_reads_haproxys_status_and_message() {
    let reason = |bytes: &[u8]| haproxy_reason(&*spec::decode(bytes));
    assert_eq!(
        reason(&spec::haproxy_disconnect(2, "timeout")),
        Some((2, "timeout".to_owned()))
    );
    assert_eq!(
        reason(&spec::haproxy_disconnect(0, "normal")),
        Some((0, "normal".to_owned()))
    );
    assert_eq!(reason(&coraza_req(1, 1, "")), None);
}

/// The goodbye of the drain: AGENT-DISCONNECT 0, then the close.
pub(crate) async fn assert_goodbye<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    let goodbye = peer.disconnect().await;
    assert_eq!(goodbye.status_code, 0);
    assert_eq!(goodbye.message, StatusCode::None.message());
    peer.closed().await;
}

#[tokio::test(flavor = "current_thread")]
async fn drain_answers_what_is_in_flight_then_says_goodbye() {
    let shutdown = CancellationToken::new();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        peer.send(&coraza_req(2, 1, "")).await;
        let (_, first) = requests.recv().await.expect("submitted");
        let (_, second) = requests.recv().await.expect("submitted");

        shutdown.cancel();
        settle().await;
        assert!(
            peer.nothing_to_read(),
            "nothing is said while a request is in flight"
        );

        second.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 2);
        assert!(
            peer.nothing_to_read(),
            "nothing is said while a request is in flight"
        );
        first.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn drain_answers_a_notify_that_arrives_after_the_signal() {
    let shutdown = CancellationToken::new();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, first) = requests.recv().await.expect("submitted");

        shutdown.cancel();
        settle().await;
        peer.send(&coraza_req(2, 1, "")).await;
        let (_, second) = requests.recv().await.expect("submitted after the signal");

        first.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        assert!(
            peer.nothing_to_read(),
            "nothing is said while a request is in flight"
        );
        second.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 2);
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn drain_answers_an_ignored_notify_after_the_signal_and_goes_on_with_what_is_in_flight() {
    let shutdown = CancellationToken::new();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        shutdown.cancel();
        settle().await;
        peer.send(&ignored(2)).await;
        assert_eq!(peer.ack().await.stream_id, 2);
        assert!(peer.nothing_to_read(), "a request is still in flight");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn drain_waits_for_a_frame_half_read_before_it_says_goodbye() {
    let shutdown = CancellationToken::new();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, mut requests| {
        peer.handshake().await;
        let frame = coraza_req(1, 1, "");
        let (head, tail) = frame.split_at(frame.len() / 2);
        peer.send(head).await;
        settle().await;

        shutdown.cancel();
        settle().await;
        assert!(peer.nothing_to_read(), "a frame is half read: no goodbye");

        peer.send(tail).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(start_paused = true)]
async fn drain_ends_when_the_budget_less_the_margin_is_spent_whatever_is_in_flight() {
    let shutdown = CancellationToken::new();
    let budget = Duration::from_secs(10);
    let (result, ()) = with_agent_until(20, &shutdown, budget, async |mut peer, mut requests| {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");

        shutdown.cancel();
        settle().await;
        tokio::time::advance(
            budget
                .saturating_sub(DRAIN_MARGIN)
                .saturating_sub(Duration::from_millis(1)),
        )
        .await;
        settle().await;
        assert!(peer.nothing_to_read(), "the budget is not spent yet");

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_goodbye(&mut peer).await;
        assert!(reply.is_closed(), "the request in flight is not answered");
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(start_paused = true)]
async fn drain_counts_the_budget_from_the_moment_the_connection_sees_the_signal() {
    let shutdown = CancellationToken::new();
    let budget = Duration::from_secs(10);
    let (result, ()) = with_agent_until(20, &shutdown, budget, async |mut peer, mut requests| {
        peer.handshake().await;
        tokio::time::advance(Duration::from_secs(20)).await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");

        shutdown.cancel();
        settle().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert!(peer.nothing_to_read(), "5 s of 10 s are spent");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

/// A connection served on a stream whose other end the test holds: `serving` is the whole life of the connection,
/// which the test polls as far as it wants.
type Serving = Pin<Box<dyn Future<Output = io::Result<()>>>>;

fn serving(
    shutdown: &CancellationToken,
    budget: Duration,
) -> (Serving, Peer, UnboundedReceiver<Sent>) {
    let (agent, io) = duplex();
    let (sent, requests) = unbounded_channel();
    let shutdown = shutdown.clone();
    let serving = Box::pin(async move {
        let load = Arc::default();
        serve(agent, 7, &Fake(sent), &load, limits(1), &shutdown, budget).await
    });
    (serving, Peer { io }, requests)
}

/// Whether `serving` is still going after it has run as far as it can.
async fn lingers(serving: &mut Serving) -> bool {
    tokio::time::timeout(Duration::ZERO, serving).await.is_err()
}

/// Runs the handshake and the shutdown of an idle connection, up to the goodbye: HAProxy's end comes back, open.
async fn idle_until_goodbye(
    serving: &mut Serving,
    mut peer: Peer,
    shutdown: &CancellationToken,
) -> Peer {
    let script = async {
        peer.handshake().await;
        shutdown.cancel();
        assert_goodbye(&mut peer).await;
        peer
    };
    within(async {
        select! {
            result = &mut *serving => panic!("the connection ended before HAProxy closed: {result:?}"),
            peer = script => peer,
        }
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn drain_lingers_after_the_goodbye_and_discards_what_haproxy_sends_until_it_closes() {
    let shutdown = CancellationToken::new();
    let (mut serving, peer, mut requests) = serving(&shutdown, BUDGET);
    let mut peer = idle_until_goodbye(&mut serving, peer, &shutdown).await;
    assert!(lingers(&mut serving).await, "HAProxy has not closed");

    peer.send(&coraza_req(2, 1, "")).await;
    peer.send(&disconnect_with_ids(0, 0)).await;
    assert!(
        lingers(&mut serving).await,
        "what HAProxy sends is not an end"
    );
    assert!(
        matches!(requests.try_recv(), Err(TryRecvError::Empty)),
        "what HAProxy sends after the goodbye is discarded"
    );

    drop(peer);
    within(serving).await.expect("the close ends it");
}

#[tokio::test(start_paused = true)]
async fn drain_stops_lingering_when_the_budget_is_spent_though_haproxy_never_closes() {
    let budget = Duration::from_secs(10);
    let shutdown = CancellationToken::new();
    let (mut serving, peer, _requests) = serving(&shutdown, budget);
    let peer = idle_until_goodbye(&mut serving, peer, &shutdown).await;
    assert!(lingers(&mut serving).await, "HAProxy has not closed");

    tokio::time::advance(budget).await;
    within(serving).await.expect("the budget ends it");
    // HAProxy's end is alive until here.
    drop(peer);
}

#[tokio::test(flavor = "current_thread")]
async fn drain_of_an_idle_connection_says_goodbye_at_once() {
    let shutdown = CancellationToken::new();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, _requests| {
        peer.handshake().await;
        shutdown.cancel();
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn drain_of_a_connection_still_in_its_handshake_says_goodbye_after_it() {
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    let (result, ()) = with_agent_until(20, &shutdown, BUDGET, async |mut peer, _requests| {
        peer.handshake().await;
        assert_goodbye(&mut peer).await;
    })
    .await;
    result.expect("the drain is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn drain_is_cut_short_by_the_caller_dropping_the_connection() {
    let (agent, io) = tokio::io::duplex(1 << 20);
    let (sent, mut requests) = unbounded_channel();
    let runtime = Fake(sent);
    let mut peer = Peer { io };
    let shutdown = CancellationToken::new();
    let load = Arc::default();
    let serving = serve(agent, 7, &runtime, &load, limits(1), &shutdown, BUDGET);
    let script = async {
        peer.handshake().await;
        peer.send(&coraza_req(1, 1, "")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        shutdown.cancel();
        settle().await;
        reply
    };
    // The reply never comes: the caller bounds the drain with a timeout, as the app does, and drops the future.
    let reply = within(async {
        select! {
            _ = serving => panic!("the drain waits for the reply"),
            reply = script => reply,
        }
    })
    .await;
    settle().await;
    assert!(reply.is_closed(), "the task that awaited the reply is gone");
    peer.closed().await;
}

/// Runs `script` as HAProxy against a connection held to `limits`, on the paused clock these tests use: a timeout
/// passes in no time, and `within` still fails a connection that hangs.
async fn with_limits<T>(
    limits: Limits,
    script: impl AsyncFnOnce(Peer, UnboundedReceiver<Sent>) -> T,
) -> (io::Result<()>, T) {
    let load = Arc::new(Load::default());
    with_bounds(limits, &CancellationToken::new(), BUDGET, &load, script).await
}

const HANDSHAKE: Duration = Duration::from_secs(2);

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_closes_a_peer_that_sends_no_hello_in_time() {
    let ((), metrics) = recorded(async |_| {
        let began = Instant::now();
        let bounds = Limits {
            handshake_timeout: HANDSHAKE,
            ..limits(20)
        };
        let (result, ()) = with_limits(bounds, async |mut peer, _| peer.refused(2).await).await;
        result.expect("a timeout is the protocol");
        assert_eq!(began.elapsed(), HANDSHAKE);
    })
    .await;
    let timed_out = r#"foulwaf_spoe_disconnects_total{side="agent",status="2"}"#;
    assert_eq!(sample(&metrics, timed_out), Some(1.0), "{metrics}");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_closes_a_peer_that_stalls_inside_its_hello() {
    let hello = spec::haproxy_hello(&spec::Hello::default());
    let bounds = Limits {
        handshake_timeout: HANDSHAKE,
        ..limits(20)
    };
    let (result, ()) = with_limits(bounds, async |mut peer, _| {
        // The prefix and the first bytes of the frame, never the rest.
        peer.send(&hello[..hello.len() - 1]).await;
        peer.refused(2).await;
    })
    .await;
    result.expect("a timeout is the protocol");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_does_not_time_out_a_hello_that_comes_in_time() {
    let bounds = Limits {
        handshake_timeout: HANDSHAKE,
        ..limits(20)
    };
    let (result, ()) = with_limits(bounds, async |mut peer, mut requests| {
        sleep(HANDSHAKE.saturating_sub(Duration::from_millis(1))).await;
        peer.handshake().await;
        // The handshake bound ends with the handshake: the connection lives on, past it.
        sleep(HANDSHAKE * 4).await;
        peer.send(&coraza_req(1, 1, "a")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_refuses_a_first_frame_over_the_size_of_a_hello_at_its_length() {
    let hello = FrameSize::HELLO.get();
    let (result, ()) = with_agent(20, async |mut peer, _| {
        // Four bytes: the length alone, over the bound. Nothing of the body is on the wire, and the agent answers.
        peer.send(&(hello + 1).to_be_bytes()).await;
        peer.refused(9).await;
    })
    .await;
    result.expect("a refusal is the protocol");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_waits_for_a_first_frame_of_the_size_of_a_hello() {
    let bounds = Limits {
        handshake_timeout: HANDSHAKE,
        ..limits(20)
    };
    let (result, ()) = with_limits(bounds, async |mut peer, _| {
        peer.send(&FrameSize::HELLO.get().to_be_bytes()).await;
        // The length is allowed: it is the handshake's time that runs out, not the frame that is refused.
        peer.refused(2).await;
    })
    .await;
    result.expect("a timeout is the protocol");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_holds_frames_to_the_negotiated_size_once_it_is_known() {
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
        peer.handshake().await;
        // Over the size a HELLO may have, under the 16380 bytes the handshake settled on.
        let long = vec![b'x'; usize::try_from(FrameSize::HELLO.get()).expect("fits") * 4];
        let headers = spec::hdrs_bin(&HEADERS);
        peer.send(&spec::notify(
            1,
            1,
            &[Spec {
                name: "coraza-req",
                args: vec![
                    ("id", Data::String(&long)),
                    ("headers", Data::Binary(&headers)),
                ],
            }],
        ))
        .await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
    })
    .await;
    result.expect("closed by the peer");
}

const IDLE: Duration = Duration::from_secs(5);

fn idle_bounds() -> Limits {
    Limits {
        idle_timeout: IDLE,
        ..limits(20)
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_says_goodbye_to_a_peer_idle_past_its_hello() {
    let ((), metrics) = recorded(async |_| {
        let (result, began) = with_limits(idle_bounds(), async |mut peer, _| {
            peer.handshake().await;
            let began = Instant::now();
            peer.refused(0).await;
            began
        })
        .await;
        result.expect("a goodbye is the protocol");
        assert_eq!(began.elapsed(), IDLE);
    })
    .await;
    let closed = "foulwaf_spoe_connections_idle_closed_total";
    assert_eq!(sample(&metrics, closed), Some(1.0), "{metrics}");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_counts_a_frame_and_its_ack_as_activity_for_its_idle_timeout() {
    let (result, ()) = with_limits(idle_bounds(), async |mut peer, mut requests| {
        peer.handshake().await;
        sleep(IDLE.saturating_sub(Duration::from_secs(1))).await;
        peer.send(&coraza_req(1, 1, "a")).await;
        // The request takes longer than the idle bound in all: the bound runs only while nothing is in flight.
        sleep(IDLE).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 1);
        // The bound starts again from the ACK.
        sleep(IDLE.saturating_sub(Duration::from_secs(1))).await;
        peer.send(&coraza_req(2, 2, "b")).await;
        let (_, reply) = requests.recv().await.expect("submitted");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(peer.ack().await.stream_id, 2);
        peer.refused(0).await;
    })
    .await;
    result.expect("a goodbye is the protocol");
}

/// The agent's end of a stream whose second write, the first ACK, takes `delay`: a HAProxy slow to read.
struct SlowSecondWrite {
    inner: DuplexStream,
    delay: Duration,
    writes: u32,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for SlowSecondWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SlowSecondWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writes == 1 {
            let delay = this.delay;
            let pause = this.pause.get_or_insert_with(|| Box::pin(sleep(delay)));
            std::task::ready!(pause.as_mut().poll(cx));
        }
        let written = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, buf));
        this.writes += 1;
        Poll::Ready(written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A frame that came with the one before it is in the buffer when the idle bound ends during that one's ACK: it is
/// activity, and is answered, not dropped by a goodbye. The `select!` picks at random between the frame and the
/// bound, so the same connection runs many times: one that drops the frame fails a round, with a chance of 2^-32
/// of passing them all.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn connection_answers_a_frame_it_has_read_when_the_idle_bound_ends() {
    for _ in 0..32 {
        let (agent, io) = tokio::io::duplex(1 << 20);
        let agent = SlowSecondWrite {
            inner: agent,
            delay: IDLE + Duration::from_secs(1),
            writes: 0,
            pause: None,
        };
        let (sent, _requests) = unbounded_channel();
        let runtime = Fake(sent);
        let load = Arc::new(Load::default());
        let shutdown = CancellationToken::new();
        let (result, ()) = within(async {
            tokio::join!(
                serve(agent, 7, &runtime, &load, idle_bounds(), &shutdown, BUDGET),
                async {
                    let mut peer = Peer { io };
                    peer.handshake().await;
                    peer.send(&[ignored(2), ignored(3)].concat()).await;
                    assert_eq!(peer.ack().await.stream_id, 2);
                    assert_eq!(peer.ack().await.stream_id, 3);
                    peer.refused(0).await;
                }
            )
        })
        .await;
        result.expect("a goodbye is the protocol");
    }
}
