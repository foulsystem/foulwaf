// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pulls, against a server in this process (D28).

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::{env, thread};

use super::*;

const KEY: &str = "s3cret-key";
/// A text of the bodies that no failure may quote.
const QUOTED: &str = "b0dy-text";
const BODY: &str = r#"{"new": [{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"4h","origin":"b0dy-text"}], "deleted": []}"#;

/// Long enough for a loaded machine, for the limits a test is not about.
const LONG: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(200);
const PATIENT: Limits = Limits {
    connect: LONG,
    read: LONG,
    total: LONG,
    bytes: 1000,
};

/// What the server does once it has sent its bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Then {
    Close,
    /// Sends nothing more until the client leaves.
    Stall,
    /// Sends a space every 10 ms until the client leaves.
    Drip,
}

/// The URL of a server that answers one request with `reply`, and the head of that request.
pub(crate) fn serve(reply: &str, then: Then) -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (heard, requests) = mpsc::channel();
    let reply = reply.to_owned();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        // A client that leaves early is what some tests are about.
        let _ = answer(stream, &reply, then, &heard);
    });
    (url, requests)
}

fn answer(
    mut stream: TcpStream,
    reply: &str,
    then: Then,
    heard: &mpsc::Sender<String>,
) -> io::Result<()> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        request.extend(byte);
    }
    let _ = heard.send(String::from_utf8(request).unwrap());
    stream.write_all(reply.as_bytes())?;
    match then {
        Then::Close => Ok(()),
        Then::Stall => stream.read_exact(&mut [0]),
        Then::Drip => loop {
            stream.write_all(b" ")?;
            thread::sleep(Duration::from_millis(10));
        },
    }
}

pub(crate) fn sized(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// `body` in two chunks, without the last one.
fn chunks(body: &str) -> String {
    let (first, second) = body.split_at(body.len() / 2);
    let chunk = |part: &str| format!("{:x}\r\n{part}\r\n", part.len());
    format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}{}",
        chunk(first),
        chunk(second)
    )
}

fn client(url: &str, limits: Limits) -> Client {
    Client::within(url, KEY, MinPrefix::default(), limits).unwrap()
}

fn pull(reply: &str, then: Then, limits: Limits) -> Pulled {
    client(&serve(reply, then).0, limits).pull(Kind::Startup)
}

/// The label and the text of the failure of `pulled`, which quotes neither the key nor the body.
fn failure(pulled: Pulled) -> (&'static str, String) {
    let failure = pulled.answer.expect_err("a failed pull");
    let shown = format!("{failure} {failure:?}");
    assert!(!shown.contains(KEY) && !shown.contains(QUOTED), "{shown}");
    (failure.label(), failure.to_string())
}

#[test]
fn a_whole_answer_is_read_in_either_framing() {
    for reply in [sized(BODY), chunks(BODY) + "0\r\n\r\n"] {
        let pulled = pull(&reply, Then::Close, PATIENT);
        assert_eq!(pulled.bytes, BODY.len() as u64, "{reply}");
        assert_eq!(pulled.answer.expect("an answer").bans.len(), 1, "{reply}");
    }
}

/// The proxy refuses every connection. A test cannot set a variable of its own process without `unsafe`.
#[test]
fn a_proxy_of_the_environment_is_not_used() {
    let status = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "client::tests::a_whole_answer_is_read_in_either_framing",
        ])
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_connection_ends_with_its_pull() {
    let (url, requests) = serve(&sized(BODY), Then::Stall);
    let client = client(&url, PATIENT);
    client.pull(Kind::Startup).answer.expect("an answer");
    requests.recv_timeout(LONG).unwrap();
    // The server ends when the client leaves.
    assert_eq!(
        requests.recv_timeout(LONG),
        Err(RecvTimeoutError::Disconnected)
    );
    drop(client);
}

#[test]
fn a_pull_sends_this_request() {
    for (kind, path, query) in [
        (Kind::Startup, "", "dedup=false&startup=true"),
        (Kind::Delta, "", "dedup=false"),
        (Kind::Delta, "/lapi/", "dedup=false"),
    ] {
        let (url, requests) = serve(&sized(BODY), Then::Close);
        client(&format!("{url}{path}"), PATIENT)
            .pull(kind)
            .answer
            .expect("an answer");
        let host = url.trim_start_matches("http://");
        let path = path.trim_end_matches('/');
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            requests.recv_timeout(LONG).unwrap(),
            format!(
                "GET {path}/v1/decisions/stream?{query} HTTP/1.1\r\nuser-agent: foulwaf/{version}\r\n\
                 accept: */*\r\nhost: {host}\r\nx-api-key: {KEY}\r\n\r\n"
            )
        );
    }
}

#[test]
fn any_status_but_200_is_a_failure() {
    for status in [201, 204, 206, 301, 304, 401, 403, 500, 503] {
        // The redirect leads to nothing: to follow it is another failure.
        let body = if matches!(status, 204 | 304) {
            String::new()
        } else {
            format!("Content-Length: {}\r\n\r\n{BODY}", BODY.len())
        };
        let reply = format!("HTTP/1.1 {status} X\r\nLocation: http://127.0.0.1:1/\r\n{body}\r\n");
        assert_eq!(
            failure(pull(&reply, Then::Close, PATIENT)),
            ("status", format!("the LAPI answered with status {status}"))
        );
    }
}

#[test]
fn a_refused_connection_is_a_failure() {
    // A port that no test can be given.
    let refused = client("http://127.0.0.1:1", PATIENT).pull(Kind::Delta);
    assert_eq!(
        failure(refused),
        ("transport", "connection refused".to_owned())
    );
    let unknown = Failure::from(ureq::Error::HostNotFound);
    assert_eq!(unknown.to_string(), "host not found");
    // No resolver is asked for a name with an empty label.
    let lookup = ("a..b", 80).to_socket_addrs().unwrap_err();
    let lookup = Failure::from(ureq::Error::Io(lookup));
    assert_eq!(lookup.to_string(), "the lookup of the host name failed");
}

#[test]
fn each_wait_has_an_end() {
    let quiet = Limits {
        read: SHORT,
        ..PATIENT
    };
    let brief = Limits {
        total: SHORT,
        ..PATIENT
    };
    let rushed = Limits {
        connect: Duration::ZERO,
        ..PATIENT
    };
    // Which of the two waits ends a connection depends on the network.
    let timeouts = client("http://lapi", PATIENT).agent.config().timeouts();
    assert_eq!(
        (timeouts.resolve, timeouts.connect),
        (Some(LONG), Some(LONG))
    );
    let half = |reply: String| reply.split_at(reply.len() / 2).0.to_owned();
    let (silent, long, late) = (
        "the LAPI went silent",
        "the answer took too long",
        "the connection took too long",
    );
    for (reply, then, limits, reason) in [
        (String::new(), Then::Stall, rushed, late),
        (String::new(), Then::Stall, quiet, silent),
        ("HTTP/1.1 200".to_owned(), Then::Stall, quiet, silent),
        (half(sized(BODY)), Then::Stall, quiet, silent),
        (half(chunks(BODY)), Then::Stall, quiet, silent),
        // Every read is short, and the whole is not.
        ("HTTP/1.1 200 ".to_owned(), Then::Drip, brief, long),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n".to_owned(),
            Then::Drip,
            brief,
            long,
        ),
    ] {
        assert_eq!(
            failure(pull(&reply, then, limits)),
            ("transport", reason.to_owned()),
            "{reply:?} {then:?}"
        );
    }
}

#[test]
fn a_body_that_is_cut_is_a_failure() {
    let half = |reply: String| reply.split_at(reply.len() - BODY.len() / 4).0.to_owned();
    let unframed = format!("HTTP/1.1 200 OK\r\n\r\n{BODY}");
    for (reply, label, reason) in [
        (half(sized(BODY)), "transport", "unexpected end of file"),
        (half(chunks(BODY)), "transport", "unexpected end of file"),
        // The JSON is whole and the chunks are not.
        (chunks(BODY), "transport", "unexpected end of file"),
        (half(unframed), "parse", "the answer is cut short"),
    ] {
        assert_eq!(
            failure(pull(&reply, Then::Close, PATIENT)),
            (label, reason.to_owned()),
            "{reply}"
        );
    }
}

#[test]
fn a_body_has_at_most_so_many_bytes() {
    let padded = |length: usize| BODY.to_owned() + &" ".repeat(length - BODY.len());
    let whole = pull(&sized(&padded(1000)), Then::Close, PATIENT);
    assert_eq!(whole.bytes, 1000);
    whole.answer.expect("an answer");
    for over in [
        sized(&padded(1001)),
        chunks(&padded(1001)) + "0\r\n\r\n",
        // The length is not believed: it is the bytes that count.
        format!("HTTP/1.1 200 OK\r\n\r\n{}", padded(5000)),
    ] {
        let over = pull(&over, Then::Close, PATIENT);
        assert_eq!(over.bytes, 1001);
        assert_eq!(
            failure(over),
            ("too_large", "the answer is over 1000 bytes".to_owned())
        );
    }
}

#[test]
fn a_body_that_is_no_answer_is_a_failure() {
    let html = format!("<html><p>{QUOTED}</p></html>");
    let message = format!(r#"{{"message": "{QUOTED}"}}"#);
    for (body, reason) in [
        (
            html.as_str(),
            "the answer is not a decision stream: line 1, column 1",
        ),
        (
            message.as_str(),
            "the answer has neither `new` nor `deleted`",
        ),
        ("", "the answer is cut short"),
    ] {
        assert_eq!(
            failure(pull(&sized(body), Then::Close, PATIENT)),
            ("parse", reason.to_owned())
        );
    }
}

#[test]
fn an_answer_of_too_many_decisions_is_too_large() {
    assert_eq!(Failure::from(Error::TooMany(2)).label(), "too_large");
}

#[test]
fn a_client_is_made_of_a_plain_url_and_a_key_and_shows_neither_secret() {
    let made = |url: &str, key: &str| Client::new(url, key, MinPrefix::default());
    for (url, stream) in [
        ("http://lapi", "http://lapi"),
        ("HTTP://lapi:8080/", "http://lapi:8080"),
        ("http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080"),
        ("http://192.0.2.1/a/b//", "http://192.0.2.1/a/b"),
        ("http://lapi/v1/a", "http://lapi/v1/a"),
        ("http://lapi/av1", "http://lapi/av1"),
    ] {
        let client = made(url, KEY).unwrap();
        assert_eq!(
            client.stream,
            format!("{stream}/v1/decisions/stream?dedup=false")
        );
        let shown = format!("{client:?}");
        assert!(!shown.contains(KEY), "{shown}");
    }
    for (url, key, reason) in [
        ("https://lapi", KEY, Unusable::NotHttp),
        ("ftp://lapi", KEY, Unusable::NotHttp),
        ("", KEY, Unusable::NotHttp),
        ("lapi", KEY, Unusable::NotHttp),
        ("lapi:8080", KEY, Unusable::NotHttp),
        ("localhost:8080/lapi", KEY, Unusable::NotHttp),
        ("//lapi", KEY, Unusable::NotHttp),
        ("http:/é", KEY, Unusable::NotHttp),
        ("http://", KEY, Unusable::Url),
        ("http://:8080", KEY, Unusable::Url),
        ("http://lapi:", KEY, Unusable::Url),
        ("http://lapi:99999", KEY, Unusable::Url),
        ("http://me:pw@lapi", KEY, Unusable::Url),
        ("http://lapi/?key=s3cret", KEY, Unusable::Url),
        ("http://lapi/#s3cret", KEY, Unusable::Url),
        ("http://lapi/a b", KEY, Unusable::Url),
        ("http://lapi/é", KEY, Unusable::Url),
        ("http://lapi/v1", KEY, Unusable::Version),
        ("http://lapi:8080/a/v1//", KEY, Unusable::Version),
        ("http://lapi", "", Unusable::Key),
        ("http://lapi", "s3cret\n", Unusable::Key),
        ("http://lapi", &"s3cret78".repeat(129), Unusable::Key),
    ] {
        assert_eq!(made(url, key).err(), Some(reason), "{url}");
        assert!(!format!("{reason} {reason:?}").contains("s3cret"));
    }
    assert_eq!(made("http://lapi", &"s3cret78".repeat(128)).err(), None);
    assert_eq!(check_url("http://lapi:8080/a"), Ok(()));
    assert_eq!(check_url("http://lapi/v1"), Err(Unusable::Version));
    for reason in [Unusable::NotHttp, Unusable::Url, Unusable::Version] {
        assert!(reason.to_string().contains("http://host[:port][/path]"));
    }
}

#[test]
fn two_clients_share_a_cursor_when_their_url_and_key_are_the_same() {
    let made = |url: &str, key: &str| Client::new(url, key, MinPrefix::default()).unwrap();
    let client = made("http://lapi:8080/a", KEY);
    assert!(client.shares_cursor(&made("http://lapi:8080/a//", KEY)));
    assert!(!client.shares_cursor(&made("http://lapi:8080/a", "another")));
    assert!(!client.shares_cursor(&made("http://lapi:8080/b", KEY)));
    assert!(client.shares_cursor(&made("HTTP://LAPI:8080/a", KEY)));
    assert!(!client.shares_cursor(&made("http://lapi:8080/A", KEY)));
    assert!(made("http://lapi", KEY).shares_cursor(&made("http://lapi:80/", KEY)));
    assert!(!made("http://lapi", KEY).shares_cursor(&made("http://lapi:8080", KEY)));
}
