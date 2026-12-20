//! The connection against HAProxy's frames, built by the spec's encoders and read by its readers (D28), over an
//! in-memory stream. A stand-in for the runtime completes each reply when the test says so: nothing waits on a clock.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use foulwaf_runtime::Summary;
use tokio::io::{DuplexStream, ReadBuf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::*;
use crate::spec::{
    self, AgentDisconnect as Disconnected, AgentHello as Hello, Data, FIN, HAPROXY_DISCONNECT,
    HAPROXY_HELLO, Message as Spec, NOTIFY, Value,
};

type Sent = (Request, oneshot::Sender<Result<Summary, Failure>>);

/// The runtime of these tests: every request goes to the test, with the sender of its reply.
struct Fake(UnboundedSender<Sent>);

impl Submit for Fake {
    fn submit(&self, request: Request) -> Reply {
        let (reply, receiver) = oneshot::channel();
        self.0.send((request, reply)).expect("the test listens");
        receiver
    }
}

/// HAProxy's end of the stream.
struct Peer {
    io: DuplexStream,
}

impl Peer {
    async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("the agent reads");
    }

    /// One whole frame, with its length prefix.
    async fn frame(&mut self) -> Vec<u8> {
        let mut length = [0; 4];
        self.io.read_exact(&mut length).await.expect("a frame");
        let rest = usize::try_from(u32::from_be_bytes(length)).expect("fits");
        let mut body = vec![0; rest];
        self.io.read_exact(&mut body).await.expect("a whole frame");
        [length.as_slice(), &body].concat()
    }

    /// The agent has nothing more to say and has closed the stream.
    async fn closed(&mut self) {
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
    async fn handshake(&mut self) {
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
    let (agent, io) = tokio::io::duplex(1 << 20);
    let (sent, requests) = unbounded_channel();
    let runtime = Fake(sent);
    let limit = NonZeroUsize::new(max_in_flight).expect("one or more");
    within(async {
        tokio::join!(
            serve(agent, 7, &runtime, limit),
            script(Peer { io }, requests)
        )
    })
    .await
}

/// Fails the test that hangs, instead of hanging it: no test waits this long unless a connection is stuck.
async fn within<T>(work: impl Future<Output = T>) -> T {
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
    within(serve(stream, 7, &Fake(sent), NonZeroUsize::MIN)).await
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
    let (result, ()) = with_agent(20, async |mut peer, mut requests| {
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
    .await;
    result.expect("closed by the peer");
}

#[tokio::test(flavor = "current_thread")]
async fn connection_stops_reading_at_the_in_flight_bound_and_resumes() {
    let (result, ()) = with_agent(2, async |mut peer, mut requests| {
        peer.handshake().await;
        for stream in 1..=3 {
            peer.send(&coraza_req(stream, 1, "")).await;
        }
        let (_, first) = requests.recv().await.expect("submitted");
        let (_, second) = requests.recv().await.expect("submitted");
        settle().await;
        assert_eq!(requests.try_recv().err(), Some(TryRecvError::Empty));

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
    })
    .await;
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
    spawnable(&serve(agent, 0, &runtime, NonZeroUsize::MIN));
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
    let serving = serve(agent, 7, &runtime, NonZeroUsize::MIN);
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
fn connection_reports_haproxys_reason_when_it_is_not_a_normal_end() {
    let reason = |bytes: &[u8]| haproxy_reason(&*spec::decode(bytes));
    assert_eq!(
        reason(&spec::haproxy_disconnect(2, "timeout")),
        Some((2, "timeout".to_owned()))
    );
    assert_eq!(reason(&spec::haproxy_disconnect(0, "normal")), None);
    assert_eq!(reason(&coraza_req(1, 1, "")), None);
}
