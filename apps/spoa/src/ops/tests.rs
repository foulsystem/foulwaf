//! The endpoint's routes, and the server behind them over loopback sockets. A wait is a poll up to `WAIT`, which only
//! a hang reaches: nothing here synchronises on a sleep, and the bounds a test sets are far under what it waits for.

use std::net::Ipv4Addr;

use http_body_util::{BodyExt, Empty};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const WAIT: Duration = Duration::from_secs(30);

/// Limits under which only the bound a test sets can be reached.
const LAX: Limits = Limits {
    max_connections: 64,
    header_timeout: WAIT,
    lifetime: WAIT,
    grace: WAIT,
};

const METRICS: &str = "metric 1\n";

/// Stands in for the protobuf exposition: the endpoint passes the bytes through.
const PROTOBUF_METRICS: &[u8] = b"\x00\xffprotobuf";

/// What the tests' `render` returns in `exposition`.
fn rendered(exposition: Exposition) -> Vec<u8> {
    match exposition {
        Exposition::Text => METRICS.as_bytes().to_vec(),
        Exposition::Protobuf => PROTOBUF_METRICS.to_vec(),
    }
}

/// What a Prometheus 3.16 that scrapes native histograms sends (`v3.16.0:scrape/scrape.go:794-810`).
const PROMETHEUS_ACCEPT: &str = "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;\
    encoding=delimited;q=0.6,application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.5,\
    application/openmetrics-text;version=0.0.1;q=0.4,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.3,\
    text/plain;version=0.0.4;q=0.2,*/*;q=0.1";

// ----------------------------------------------------------------------------------------------------- route

fn answer(method: &Method, path: &str, ready: bool) -> (StatusCode, String) {
    let answer = route(
        method,
        Version::HTTP_11,
        path,
        ready,
        Exposition::Text,
        rendered,
        None,
    );
    (
        answer.status,
        String::from_utf8(answer.body).expect("UTF-8"),
    )
}

#[test]
fn healthz_answers_200_ready_or_not() {
    for ready in [false, true] {
        assert_eq!(
            answer(&Method::GET, "/healthz", ready),
            (StatusCode::OK, "ok\n".to_owned())
        );
    }
}

#[test]
fn readyz_follows_the_flag() {
    assert_eq!(
        answer(&Method::GET, "/readyz", true),
        (StatusCode::OK, "ready\n".to_owned())
    );
    assert_eq!(
        answer(&Method::GET, "/readyz", false),
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n".to_owned())
    );
}

#[test]
fn metrics_answers_what_render_returns_in_each_exposition_with_its_content_type() {
    let metrics = |exposition| {
        route(
            &Method::GET,
            Version::HTTP_11,
            "/metrics",
            false,
            exposition,
            rendered,
            None,
        )
    };
    let text = metrics(Exposition::Text);
    assert_eq!(text.status, StatusCode::OK);
    assert_eq!(text.body, METRICS.as_bytes());
    assert_eq!(text.content_type, PROMETHEUS);
    let protobuf = metrics(Exposition::Protobuf);
    assert_eq!(protobuf.status, StatusCode::OK);
    assert_eq!(protobuf.body, PROTOBUF_METRICS);
    assert_eq!(protobuf.content_type, PROTOBUF);
}

#[test]
fn only_metrics_renders() {
    for path in ["/healthz", "/readyz", "/nothing"] {
        route(
            &Method::GET,
            Version::HTTP_11,
            path,
            true,
            Exposition::Protobuf,
            |_| panic!("`{path}` renders nothing"),
            None,
        );
    }
}

// ------------------------------------------------------------------------------------------------- negotiate

#[test]
fn the_accept_header_of_a_prometheus_that_scrapes_native_histograms_gets_protobuf() {
    assert_eq!(
        Exposition::negotiate(PROMETHEUS_ACCEPT.as_bytes()),
        Exposition::Protobuf
    );
    assert_eq!(
        Exposition::negotiate(PROTOBUF.as_bytes()),
        Exposition::Protobuf
    );
    for accept in [
        "application/vnd.google.protobuf",
        "APPLICATION/VND.GOOGLE.PROTOBUF; Proto=\"io.prometheus.client.MetricFamily\"; q=1",
        "text/plain, application/vnd.google.protobuf;encoding=delimited;q=0.001",
        "application/vnd.google.protobuf;charset=x",
    ] {
        assert_eq!(
            Exposition::negotiate(accept.as_bytes()),
            Exposition::Protobuf,
            "{accept}"
        );
    }
}

#[test]
fn any_other_accept_header_gets_text() {
    for accept in [
        "",
        "*/*",
        "text/plain;version=0.0.4",
        "application/openmetrics-text;version=1.0.0",
        // Prometheus without native histograms (`v3.16.0:config/config.go:68-72` without the protobuf).
        "application/openmetrics-text;version=1.0.0;q=0.5,text/plain;version=0.0.4;q=0.4,*/*;q=0.3",
        "application/vnd.google.protobuf;q=0",
        "application/vnd.google.protobuf;q=0.000",
        "application/vnd.google.protobuf;q=x",
        "application/vnd.google.protobuf;encoding=text",
        "application/vnd.google.protobuf;encoding=compact-text",
        "application/vnd.google.protobuf;proto=io.prometheus.client.Other",
        "application/vnd.google.protobuf-x",
        "x-application/vnd.google.protobuf",
    ] {
        assert_eq!(
            Exposition::negotiate(accept.as_bytes()),
            Exposition::Text,
            "{accept}"
        );
    }
    assert_eq!(
        Exposition::negotiate(b"application/vnd.google.protobuf\xff"),
        Exposition::Text,
        "not UTF-8"
    );
}

#[test]
fn an_unknown_path_is_404() {
    for path in ["/", "/nothing", "/metrics/", "/healthz/x"] {
        assert_eq!(
            answer(&Method::GET, path, true).0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[test]
fn debug_rules_is_404_without_the_rule_profile_and_answers_its_query_with_it() {
    assert_eq!(
        answer(&Method::GET, "/debug/rules?application=main", true).0,
        StatusCode::NOT_FOUND
    );
    let rules = |application: &str, top: usize| Some(format!("{application} {top}"));
    let debug = |target: &str| {
        route(
            &Method::GET,
            Version::HTTP_11,
            target,
            false,
            Exposition::Text,
            |_| panic!("no scrape"),
            Some(&rules),
        )
    };
    let answer = debug("/debug/rules?application=main&top=2");
    assert_eq!(
        (answer.status, answer.content_type, answer.body.as_slice()),
        (StatusCode::OK, JSON, &b"main 2"[..])
    );
    assert_eq!(debug("/debug/rules").status, StatusCode::BAD_REQUEST);
    assert_eq!(
        debug("/debug/rules/?application=main").status,
        StatusCode::NOT_FOUND
    );
    let post = route(
        &Method::POST,
        Version::HTTP_11,
        "/debug/rules?application=main",
        true,
        Exposition::Text,
        rendered,
        Some(&rules),
    );
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[test]
fn head_is_answered_like_get() {
    assert_eq!(
        answer(&Method::HEAD, "/healthz", true),
        answer(&Method::GET, "/healthz", true)
    );
}

#[test]
fn a_method_other_than_get_and_head_is_405_on_every_path() {
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        for path in ["/healthz", "/metrics", "/nothing"] {
            assert_eq!(
                answer(&method, path, true).0,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }
}

#[test]
fn a_version_older_than_http_1_1_is_505_before_anything_else() {
    for version in [Version::HTTP_09, Version::HTTP_10] {
        for method in [Method::GET, Method::POST] {
            let answer = route(
                &method,
                version,
                "/healthz",
                true,
                Exposition::Text,
                rendered,
                None,
            );
            assert_eq!(answer.status, StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
    }
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let answer = route(
            &Method::GET,
            version,
            "/healthz",
            true,
            Exposition::Text,
            rendered,
            None,
        );
        assert_eq!(answer.status, StatusCode::OK, "{version:?}");
    }
}

// -------------------------------------------------------------------------------------------------- sockets

/// An endpoint on a free loopback port, whose `/readyz` follows the returned flag.
async fn started(limits: Limits) -> (Ops, Arc<AtomicBool>) {
    let ready = Arc::new(AtomicBool::new(true));
    let ops = Ops::start(
        (Ipv4Addr::LOCALHOST, 0).into(),
        Arc::clone(&ready),
        rendered,
        Some(Arc::new(|application: &str, top: usize| {
            (application == "main").then(|| format!("{{\"top\":{top}}}"))
        })),
        limits,
    )
    .await
    .expect("binds");
    (ops, ready)
}

async fn connect(addr: SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.expect("connects")
}

/// Sends `request` and reads what the server says until it closes: head and body.
async fn exchange(addr: SocketAddr, request: &str) -> (String, String) {
    let mut stream = connect(addr).await;
    stream
        .write_all(request.as_bytes())
        .await
        .expect("sends the request");
    let text = ended(&mut stream).await;
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    (head.to_owned(), body.to_owned())
}

/// What the server sends before it closes the connection, which it must do within `WAIT`.
async fn ended(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let read = timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .expect("the server closes the connection");
    // A reset is a close too: the server may drop a connection that still has unread bytes.
    drop(read);
    String::from_utf8(bytes).expect("UTF-8")
}

/// The `GET path` of a client that closes after it.
async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
    let (head, body) = exchange(addr, &request).await;
    (status(&head), body)
}

fn status(head: &str) -> u16 {
    head.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status line")
}

#[tokio::test]
async fn the_endpoint_answers_its_three_paths_and_follows_the_ready_flag() {
    let (ops, ready) = started(LAX).await;
    let addr = ops.addr();
    assert_eq!(get(addr, "/healthz").await, (200, "ok\n".to_owned()));
    assert_eq!(get(addr, "/readyz").await, (200, "ready\n".to_owned()));
    ready.store(false, Ordering::Release);
    assert_eq!(get(addr, "/readyz").await, (503, "not ready\n".to_owned()));
    assert_eq!(get(addr, "/healthz").await.0, 200);
    assert_eq!(get(addr, "/metrics").await, (200, METRICS.to_owned()));
    assert_eq!(
        get(addr, "/metrics?x=1").await.0,
        200,
        "the query is not the path"
    );
    assert_eq!(get(addr, "/nothing").await.0, 404);
    assert_eq!(
        get(addr, "/debug/rules?application=main&top=3").await,
        (200, "{\"top\":3}".to_owned())
    );
    assert_eq!(get(addr, "/debug/rules?application=other").await.0, 404);
    assert_eq!(get(addr, "/debug/rules?top=3").await.0, 400);
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_says_what_a_scrape_is() {
    let (ops, _) = started(LAX).await;
    let request = "GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    let (head, _) = exchange(ops.addr(), request).await;
    let head = head.to_ascii_lowercase();
    assert!(
        head.contains(&format!("content-type: {PROMETHEUS}")),
        "{head}"
    );
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_serves_protobuf_to_a_scrape_that_accepts_it() {
    let (ops, _) = started(LAX).await;
    // The header may come in several lines: any of them asking for protobuf is enough.
    let request = format!(
        "GET /metrics HTTP/1.1\r\nHost: test\r\nAccept: text/plain\r\nAccept: {PROMETHEUS_ACCEPT}\r\n\
         Connection: close\r\n\r\n"
    );
    let mut stream = connect(ops.addr()).await;
    stream
        .write_all(request.as_bytes())
        .await
        .expect("sends the request");
    let mut bytes = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .expect("the server closes the connection")
        .expect("reads the answer");
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("a head");
    let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
    assert!(
        head.contains(&format!("content-type: {}", PROTOBUF.to_ascii_lowercase())),
        "{head}"
    );
    assert_eq!(&bytes[end + 4..], PROTOBUF_METRICS);
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_answers_head_without_a_body_and_post_with_405_and_the_methods_it_allows() {
    let (ops, _) = started(LAX).await;
    let head = "HEAD /healthz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    let (line, body) = exchange(ops.addr(), head).await;
    assert_eq!(status(&line), 200);
    assert_eq!(body, "");
    let post =
        "POST /healthz HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (line, _) = exchange(ops.addr(), post).await;
    assert_eq!(status(&line), 405);
    assert!(
        line.to_ascii_lowercase()
            .contains(&format!("allow: {}", ALLOWED.to_ascii_lowercase())),
        "{line}"
    );
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_answers_a_request_older_than_http_1_1_with_505() {
    let (ops, _) = started(LAX).await;
    let (head, _) = exchange(ops.addr(), "GET /healthz HTTP/1.0\r\n\r\n").await;
    assert_eq!(status(&head), 505, "{head}");
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_serves_http_2_in_cleartext() {
    let (ops, _) = started(LAX).await;
    let stream = connect(ops.addr()).await;
    let (mut client, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("an HTTP/2 handshake");
    let driver = tokio::spawn(connection);
    let request = Request::get("/healthz")
        .body(Empty::<Bytes>::new())
        .expect("a request");
    let response = client.send_request(request).await.expect("an answer");
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.expect("a body");
    assert_eq!(body.to_bytes(), "ok\n");
    drop(client);
    driver.abort();
    ops.stop().await;
}

#[tokio::test]
async fn the_endpoint_serves_a_second_request_on_the_same_connection() {
    let (ops, _) = started(LAX).await;
    let mut stream = connect(ops.addr()).await;
    for _ in 0..2 {
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .expect("sends");
        assert!(answered(&mut stream).await.ends_with("\r\n\r\nok\n"));
    }
    ops.stop().await;
}

/// The answer to a request that keeps its connection open: it ends with the body of `/healthz`.
async fn answered(stream: &mut TcpStream) -> String {
    let mut text = Vec::new();
    let mut chunk = [0; 512];
    while !text.ends_with(b"ok\n") {
        let read = timeout(WAIT, stream.read(&mut chunk))
            .await
            .expect("an answer")
            .expect("reads");
        assert_ne!(read, 0, "the server closed before it answered");
        text.extend_from_slice(chunk.get(..read).expect("what was read"));
    }
    String::from_utf8(text).expect("UTF-8")
}

#[tokio::test]
async fn the_endpoint_serves_at_most_max_connections_and_closes_the_one_over_it() {
    let (ops, _) = started(Limits {
        max_connections: 1,
        ..LAX
    })
    .await;
    let addr = ops.addr();
    let mut first = connect(addr).await;
    first
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("sends");
    answered(&mut first).await;

    // The second connection is accepted by the system and closed by the server, with no answer.
    let mut second = connect(addr).await;
    drop(
        second
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
            .await,
    );
    assert_eq!(ended(&mut second).await, "");

    // The first one still lives; once it is gone, its place is free.
    first
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("sends");
    answered(&mut first).await;
    drop(first);
    loop {
        let mut next = connect(addr).await;
        drop(
            next.write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .await,
        );
        if ended(&mut next).await.starts_with("HTTP/1.1 200") {
            break;
        }
        tokio::task::yield_now().await;
    }
    ops.stop().await;
}

#[tokio::test]
async fn a_client_that_says_nothing_or_stops_inside_its_headers_does_not_block_the_others() {
    let (ops, _) = started(Limits {
        grace: Duration::from_millis(50),
        ..LAX
    })
    .await;
    let addr = ops.addr();
    let _silent = connect(addr).await;
    let mut partial = connect(addr).await;
    partial
        .write_all(b"GET /healthz HTTP/1.1\r\nHost:")
        .await
        .expect("sends");
    assert_eq!(get(addr, "/readyz").await.0, 200);
    assert_eq!(get(addr, "/healthz").await.0, 200);
    ops.stop().await;
}

#[tokio::test]
async fn a_client_whose_headers_are_too_slow_is_cut_at_the_header_timeout() {
    let (ops, _) = started(Limits {
        header_timeout: Duration::from_millis(50),
        ..LAX
    })
    .await;
    let mut slow = connect(ops.addr()).await;
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost:")
        .await
        .expect("sends");
    assert!(!ended(&mut slow).await.contains("200"));
    ops.stop().await;
}

#[tokio::test]
async fn a_connection_is_cut_at_its_lifetime_whatever_it_does() {
    let (ops, _) = started(Limits {
        lifetime: Duration::from_millis(50),
        ..LAX
    })
    .await;
    let mut silent = connect(ops.addr()).await;
    assert_eq!(ended(&mut silent).await, "");
    ops.stop().await;
}

#[tokio::test]
async fn stop_ends_with_a_client_that_stopped_inside_its_request_and_closes_the_listener() {
    let (ops, _) = started(Limits {
        grace: Duration::from_millis(50),
        ..LAX
    })
    .await;
    let addr = ops.addr();
    let mut stuck = connect(addr).await;
    stuck
        .write_all(b"GET /healthz HTTP/1.1\r\nHost:")
        .await
        .expect("sends");
    let mut idle = connect(addr).await;
    idle.write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("sends");
    answered(&mut idle).await;
    // The stuck client is in the server's hands once the idle one, accepted after it, has its answer.
    timeout(WAIT, ops.stop()).await.expect("stop ends");
    // Stopped means stopped: the listener is closed when `stop` returns, not some time after.
    drop(TcpListener::bind(addr).await.expect("the port is free"));
    assert!(!ended(&mut stuck).await.contains("200"));
    assert_eq!(ended(&mut idle).await, "");
}

#[tokio::test]
async fn dropping_the_endpoint_stops_it_and_ends_the_connections() {
    let (ops, _) = started(LAX).await;
    let addr = ops.addr();
    let mut idle = connect(addr).await;
    idle.write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("sends");
    answered(&mut idle).await;
    drop(ops);
    // The connection is idle and its lifetime is `WAIT`: only the stop ends it before.
    assert_eq!(ended(&mut idle).await, "");
    loop {
        if TcpStream::connect(addr).await.is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn an_address_in_use_is_an_error_naming_it() {
    let (ops, _) = started(LAX).await;
    let taken = ops.addr();
    let error = Ops::start(taken, Arc::new(AtomicBool::new(true)), rendered, None, LAX)
        .await
        .expect_err("in use");
    let message = error.to_string();
    assert!(message.contains(&taken.to_string()), "{message}");
    ops.stop().await;
}

#[test]
fn the_default_limits_are_coraza_spoas_where_hyper_has_the_knob() {
    let limits = Limits::default();
    assert_eq!(limits.header_timeout, Duration::from_secs(5));
    assert_eq!(limits.lifetime, Duration::from_secs(60));
}
