// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The accept loop over real loopback sockets, and the drain. The runtime is a stand-in that completes each reply
//! when the test says so, and nothing waits on a clock: the budgets are zero or long, never in between (D28).

use std::future::pending;
use std::net::Ipv4Addr;
use std::path::Path;

use foulwaf_runtime::Summary;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::*;
use crate::connection::tests::{Fake, Peer, Sent, assert_goodbye, limits, within};
use crate::spec::{self, Data, FIN, Message as Spec, NOTIFY};
use crate::telemetry::tests::{recorded, sample};
use crate::testlog::capture;

/// Long enough never to run out in a test that works, short enough to end a test that hangs.
const WAIT: Duration = Duration::from_secs(30);

fn yaml(extra: &str) -> Config {
    let text = format!("bind: 127.0.0.1:9000\n{extra}");
    Config::from_yaml(&text, Path::new("test.yaml")).expect("a valid config")
}

#[test]
fn the_budget_is_the_queue_timeout_plus_the_longest_evaluation_timeout_plus_the_margin() {
    let config = yaml(
        "queue_timeout: 3s\napplications:\n  - name: a\n    evaluation_timeout: 4s\n    directives: ''\n  - name: b\n    evaluation_timeout: 9s\n    directives: ''\n  - name: c\n    evaluation_timeout: 5s\n    directives: ''\n",
    );
    assert_eq!(
        drain_budget(&config),
        Duration::from_secs(12) + DRAIN_MARGIN
    );
}

#[test]
fn the_budget_of_a_config_without_application_is_the_queue_timeout_plus_the_margin() {
    let config = yaml("queue_timeout: 3s\n");
    assert_eq!(drain_budget(&config), Duration::from_secs(3) + DRAIN_MARGIN);
}

/// `timeout processing` of `haproxy/spoe.cfg` must exceed the longest the agent takes to answer, `queue_timeout`
/// plus the longest `evaluation_timeout` (D37, D206): past it, HAProxy denies the request itself, with no cause in
/// the agent's metrics.
#[test]
fn haproxy_waits_for_the_longest_answer_of_the_defaults_and_of_the_e2e_profile() {
    let spoe = include_str!("../../haproxy/spoe.cfg");
    let value = spoe
        .lines()
        .find_map(|line| line.trim().strip_prefix("timeout processing "))
        .expect("`timeout processing` in spoe.cfg");
    let processing = match (value.strip_suffix("ms"), value.strip_suffix('s')) {
        (Some(ms), _) => Duration::from_millis(ms.parse().expect("milliseconds")),
        (None, Some(s)) => Duration::from_secs(s.parse().expect("seconds")),
        (None, None) => panic!("`{value}` is neither seconds nor milliseconds"),
    };

    let e2e = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../e2e/foulwaf.yaml"
    ))
    .expect("e2e/foulwaf.yaml is read");
    let profile = Config::from_yaml(&e2e, Path::new("e2e/foulwaf.yaml")).expect("a valid config");
    let defaults = yaml("applications:\n  - name: a\n    directives: ''\n");
    for (name, config) in [("the defaults", defaults), ("the e2e profile", profile)] {
        let evaluation = config
            .applications
            .iter()
            .map(|application| application.evaluation_timeout)
            .max()
            .expect("an application");
        let slowest = config.queue_timeout + evaluation;
        assert!(
            slowest < processing,
            "{name}: the agent may take {slowest:?}, HAProxy waits {processing:?}"
        );
    }
}

/// A listener on an ephemeral loopback port, and a client connected to it.
async fn pair() -> (TcpListener, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let client = TcpStream::connect(listener.local_addr().expect("bound"))
        .await
        .expect("connects");
    (listener, client)
}

#[tokio::test(flavor = "current_thread")]
async fn accept_sets_tcp_nodelay_on_the_connection() {
    let (listener, _client) = pair().await;
    let stream = accept(&listener).await;
    assert!(stream.nodelay().expect("reads the option"));
}

impl Peer<TcpStream> {
    /// The goodbye and the close, then HAProxy closes too: the agent's close lingers until it does.
    async fn goodbye(mut self) {
        assert_goodbye(&mut self).await;
    }

    async fn notify(&mut self, stream: u64) {
        let headers = spec::hdrs_bin(&[(b"host".as_slice(), b"example.test".as_slice())]);
        let message = Spec {
            name: "coraza-req",
            args: vec![
                ("app", Data::String(b"main")),
                ("src-ip", Data::Ipv4(Ipv4Addr::LOCALHOST)),
                ("method", Data::String(b"GET")),
                ("path", Data::String(b"/")),
                ("headers", Data::Binary(&headers)),
            ],
        };
        self.send(&spec::notify(stream, 1, &[message])).await;
    }
}

/// Starts the loop on a fresh listener; `connect` gives one more client.
struct Agent {
    addr: std::net::SocketAddr,
    requests: UnboundedReceiver<Sent>,
    load: Arc<Load>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Agent {
    async fn start(budget: Duration) -> Self {
        Self::capped(budget, 64).await
    }

    /// Like `start`, closing a connection that finds `max_connections` open.
    async fn capped(budget: Duration, max_connections: usize) -> Self {
        let max_connections = NonZeroUsize::new(max_connections).expect("one or more");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("bound");
        let (sent, requests) = unbounded_channel();
        let shutdown = CancellationToken::new();
        let load = Arc::new(Load::default());
        let task = tokio::spawn(run(
            listener,
            Arc::new(Fake(sent)),
            Arc::clone(&load),
            limits(4),
            max_connections,
            budget,
            shutdown.clone(),
        ));
        Self {
            addr,
            requests,
            load,
            shutdown,
            task,
        }
    }

    async fn connect(&self) -> Peer<TcpStream> {
        let mut peer = Peer {
            io: TcpStream::connect(self.addr).await.expect("connects"),
        };
        peer.handshake().await;
        peer
    }

    async fn request(&mut self) -> Sent {
        self.requests.recv().await.expect("a request")
    }

    /// Cancels the shutdown signal and waits for the loop to end.
    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.expect("the loop does not panic");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn connections_are_numbered_from_one_in_the_order_of_the_accepts() {
    within(async {
        let mut agent = Agent::start(WAIT).await;
        let mut first = agent.connect().await;
        first.notify(5).await;
        let (request, reply) = agent.request().await;
        assert_eq!(request.id, "1-5-1");
        reply.send(Ok(Summary::default())).expect("awaited");
        spec::ack(&first.frame().await);

        let mut second = agent.connect().await;
        second.notify(6).await;
        let (request, reply) = agent.request().await;
        assert_eq!(request.id, "2-6-1");
        reply.send(Ok(Summary::default())).expect("awaited");
        spec::ack(&second.frame().await);
        // HAProxy closes first or last: the agent's close lingers until it does.
        drop((first, second));
        agent.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_answers_what_is_in_flight_then_every_connection_says_goodbye() {
    within(async {
        let mut agent = Agent::start(WAIT).await;
        let mut busy = agent.connect().await;
        let idle = agent.connect().await;
        busy.notify(1).await;
        let (_request, reply) = agent.request().await;
        agent.shutdown.cancel();
        idle.goodbye().await;
        reply.send(Ok(Summary::default())).expect("awaited");
        let ack = spec::ack(&busy.frame().await);
        assert_eq!((ack.stream_id, ack.frame_id), (1, 1));
        busy.goodbye().await;
        agent.task.await.expect("the loop does not panic");
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_loop_counts_its_connections_what_is_in_flight_and_its_goodbyes() {
    let (during, after) = recorded(async |metrics| {
        within(async {
            let mut agent = Agent::start(WAIT).await;
            let mut busy = agent.connect().await;
            let idle = agent.connect().await;
            busy.notify(1).await;
            let (_request, reply) = agent.request().await;
            agent.load.publish();
            let during = metrics.render();
            agent.shutdown.cancel();
            idle.goodbye().await;
            reply.send(Ok(Summary::default())).expect("awaited");
            spec::ack(&busy.frame().await);
            busy.goodbye().await;
            agent.task.await.expect("the loop does not panic");
            agent.load.publish();
            during
        })
        .await
    })
    .await;
    assert_eq!(sample(&during, "foulwaf_spoe_connections"), Some(2.0));
    assert_eq!(sample(&during, "foulwaf_spoe_in_flight"), Some(1.0));
    for (series, value) in [
        ("foulwaf_spoe_connections", 0.0),
        ("foulwaf_spoe_connections_total", 2.0),
        ("foulwaf_spoe_in_flight", 0.0),
        (
            r#"foulwaf_spoe_disconnects_total{side="agent",status="0"}"#,
            2.0,
        ),
    ] {
        assert_eq!(sample(&after, series), Some(value), "{series} in {after}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_stops_accepting() {
    within(async {
        let agent = Agent::start(WAIT).await;
        let addr = agent.addr;
        agent.stop().await;
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "the listener is closed"
        );
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_still_in_its_handshake_when_the_budget_ends_is_cut_and_the_loop_still_ends() {
    let (log, _guard) = capture();
    within(async {
        let agent = Agent::start(Duration::ZERO).await;
        // Accepted first: the connection that follows has its HELLO answered once this one is in the loop's hands.
        let mut stalled = Peer {
            io: TcpStream::connect(agent.addr).await.expect("connects"),
        };
        let _after = agent.connect().await;
        agent.shutdown.cancel();
        agent.task.await.expect("the loop does not panic");
        let mut rest = Vec::new();
        stalled.io.read_to_end(&mut rest).await.ok();
        assert!(rest.is_empty(), "no frame for a connection with no HELLO");
    })
    .await;
    assert!(log.text().contains("cut"), "{}", log.text());
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_that_breaks_the_protocol_does_not_stop_the_loop() {
    within(async {
        let mut agent = Agent::start(WAIT).await;
        // Not a HAPROXY-HELLO: the connection ends with a disconnect, and the loop goes on.
        let mut bad = Peer {
            io: TcpStream::connect(agent.addr).await.expect("connects"),
        };
        bad.send(&spec::frame(NOTIFY, FIN, 1, 1, &[])).await;
        let _ = bad.frame().await;
        let mut good = agent.connect().await;
        good.notify(2).await;
        let (request, reply) = agent.request().await;
        assert_eq!(request.id, "2-2-1");
        reply.send(Ok(Summary::default())).expect("awaited");
        assert_eq!(spec::ack(&good.frame().await).stream_id, 2);
        drop((bad, good));
        agent.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn drain_returns_zero_when_every_task_ended_within_the_budget() {
    let mut tasks = JoinSet::new();
    tasks.spawn(async {});
    tasks.spawn(async {});
    assert_eq!(drain(&mut tasks, WAIT).await, 0);
    assert!(tasks.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn drain_aborts_and_counts_the_tasks_still_running_at_the_end_of_the_budget() {
    let (log, _guard) = capture();
    let mut tasks = JoinSet::new();
    tasks.spawn(async {});
    // The task that ended is joined, not counted as cut.
    tokio::task::yield_now().await;
    tasks.spawn(pending());
    tasks.spawn(pending());
    assert_eq!(drain(&mut tasks, Duration::ZERO).await, 2);
    assert!(tasks.is_empty());
    assert_eq!(
        log.text(),
        "",
        "an aborted task is the expected end, not an error"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_panicked_connection_task_is_logged_by_the_loop_and_by_the_drain() {
    let (log, _guard) = capture();
    let mut tasks = JoinSet::new();
    tasks.spawn(async { panic!("boom") });
    assert_eq!(drain(&mut tasks, WAIT).await, 0);
    assert!(
        log.text().contains("a connection task failed"),
        "{}",
        log.text()
    );
}

/// A task that panics as the abort drops it was not cut: it is logged as a task that panics in the loop is.
#[tokio::test(flavor = "current_thread")]
async fn a_task_that_panics_under_the_abort_is_logged_and_not_counted_as_cut() {
    struct PanicsOnDrop;
    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            panic!("boom");
        }
    }

    let (log, _guard) = capture();
    let mut tasks = JoinSet::new();
    tasks.spawn(async {
        let _held = PanicsOnDrop;
        pending::<()>().await;
    });
    tasks.spawn(pending());
    // Both are running when the budget ends.
    tokio::task::yield_now().await;
    assert_eq!(drain(&mut tasks, Duration::ZERO).await, 1);
    assert!(tasks.is_empty());
    assert_eq!(log.text().matches("a connection task failed").count(), 1);
}

/// A connection that the agent closes at its accept: it reads to the end without a byte.
async fn assert_closed_at_the_accept(agent: &Agent) {
    let mut over = Peer {
        io: TcpStream::connect(agent.addr).await.expect("connects"),
    };
    over.closed().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_over_the_cap_is_closed_and_the_others_are_served() {
    let (log, _guard) = capture();
    let ((), metrics) = recorded(async |_| {
        within(async {
            let mut agent = Agent::capped(WAIT, 2).await;
            let mut first = agent.connect().await;
            let mut second = agent.connect().await;
            assert_closed_at_the_accept(&agent).await;
            assert_closed_at_the_accept(&agent).await;
            // The refused connections cost the others nothing: both are served.
            for (peer, stream) in [(&mut first, 1), (&mut second, 2)] {
                peer.notify(stream).await;
                let (_, reply) = agent.request().await;
                reply.send(Ok(Summary::default())).expect("awaited");
                assert_eq!(spec::ack(&peer.frame().await).stream_id, stream);
            }
            // A place that is freed is taken again, and the cap is met again later.
            first.send(&spec::haproxy_disconnect(0, "normal")).await;
            let _ = first.frame().await;
            first.closed().await;
            let third = agent.connect().await;
            assert_closed_at_the_accept(&agent).await;
            drop((second, third));
            agent.stop().await;
        })
        .await;
    })
    .await;
    assert_eq!(
        sample(&metrics, "foulwaf_spoe_connections_refused_total"),
        Some(3.0),
        "{metrics}"
    );
    // The accepted connections are counted once, the refused ones not at all.
    assert_eq!(
        sample(&metrics, "foulwaf_spoe_connections_total"),
        Some(3.0),
        "{metrics}"
    );
    // One warning for each run of refusals, not one for each connection.
    assert_eq!(
        log.text().matches("too many connections").count(),
        2,
        "{}",
        log.text()
    );
}

/// The tasks of connections that open and close at once are joined as the accepts come, not after them: with the
/// accept ready at every turn (the clients are connected, and gone, before the first turn, so the backlog is never
/// empty), the loop never waits, and only its reaping of the ended tasks keeps the set from growing (D223).
#[tokio::test(flavor = "current_thread")]
async fn the_tasks_of_ended_connections_are_joined_while_accepts_keep_coming() {
    const CAP: usize = 2;
    const FLOOD: usize = 100;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("bound");
    for _ in 0..FLOOD {
        drop(TcpStream::connect(addr).await.expect("connects"));
    }
    let (sent, _requests) = unbounded_channel();
    let max_connections = NonZeroUsize::new(CAP).expect("one or more");
    let mut accepting = Accepting {
        runtime: Arc::new(Fake(sent)),
        load: Arc::new(Load::default()),
        limits: limits(4),
        max_connections,
        budget: WAIT,
        shutdown: CancellationToken::new(),
        places: Arc::new(Semaphore::new(CAP)),
        full: false,
        connections: JoinSet::new(),
        number: 0,
    };
    let mut most = 0;
    for _ in 0..FLOOD {
        assert!(accepting.turn(&listener).await.is_continue());
        // Every connection ends on its first read, and frees its place: the next accept is ready too.
        while accepting.places.available_permits() < CAP {
            tokio::task::yield_now().await;
        }
        most = most.max(accepting.connections.len());
    }
    assert_eq!(accepting.number, u64::try_from(FLOOD).expect("fits"));
    assert!(
        most <= CAP,
        "{most} tasks unjoined at once, after {FLOOD} connections that ended"
    );
}
