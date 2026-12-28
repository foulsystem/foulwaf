//! The downloads, against a TLS server in this process, and their schedule, on a clock of the test (D28).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Mutex;

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit, with_local_recorder,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use tracing_subscriber::fmt::format::FmtSpan;

use super::*;
use crate::config::Config;
use crate::testlog::{Log, ask_every_subscriber};

/// The self-signed certificate of the server, for `localhost` and 127.0.0.1, until 2126.
pub(crate) const CERTIFICATE: &[u8] = include_bytes!("testdata/server.pem");
/// Another one, of no server.
pub(crate) const OTHER_CERTIFICATE: &[u8] = include_bytes!("testdata/other.pem");
const KEY: &[u8] = include_bytes!("testdata/server.key.der");

/// The secret of the URLs, which no output may hold.
const SECRET: &str = "s3cret";

pub(crate) const WAIT: Duration = Duration::from_secs(10);

/// What the server does with a connection once it has read the request.
pub(crate) enum Reply {
    /// Sends this and closes.
    Answer(Vec<u8>),
    /// Sends this, and the connection is cut without the end of TLS.
    Cut(Vec<u8>),
    /// Sends this and then nothing, until the client leaves.
    Stall(Vec<u8>),
    /// Sends this, then a byte every 20 ms.
    Drip(Vec<u8>),
    /// Waits to be told, then does as [`Answer`](Self::Answer).
    Gated(Receiver<()>, Vec<u8>),
}

/// The bytes of an answer with `headers`, each ended by CRLF, and `body`, with its length unless `headers` say it.
pub(crate) fn page(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let length = if headers.contains("Content-Length") || headers.contains("Transfer-Encoding") {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    let head = format!("HTTP/1.1 {status}\r\n{headers}{length}Connection: close\r\n\r\n");
    [head.as_bytes(), body].concat()
}

pub(crate) fn answer(status: &str, headers: &str, body: &[u8]) -> Reply {
    Reply::Answer(page(status, headers, body))
}

/// A TLS server that gives each connection the next reply, and refuses them once it has none left.
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    /// The head of each request.
    pub(crate) requests: Receiver<String>,
}

impl Server {
    pub(crate) fn start(replies: Vec<Reply>) -> Self {
        let provider = Arc::new(provider());
        let certificate = certificates(CERTIFICATE).unwrap()[0].der().to_vec();
        let tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.into()],
                PrivatePkcs8KeyDer::from(KEY).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = Arc::new(tls);
        let (heard, requests) = mpsc::channel();
        thread::spawn(move || {
            for reply in replies {
                let (tcp, _) = listener.accept().unwrap();
                // A client that refuses the certificate or leaves early is what some tests are about.
                let _ = serve(tcp, Arc::clone(&tls), reply, &heard);
            }
        });
        Self { addr, requests }
    }

    /// The URL of the list, with a secret in its query string.
    pub(crate) fn url(&self) -> String {
        format!("https://{}/list?token={SECRET}", self.addr)
    }

    fn label(&self) -> String {
        format!("https://{}/list", self.addr)
    }

    fn request(&self) -> String {
        self.requests.recv_timeout(WAIT).unwrap()
    }
}

#[expect(deprecated, reason = "the provider of the client (D243)")]
fn provider() -> rustls::crypto::CryptoProvider {
    ring::default_provider()
}

fn serve(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    reply: Reply,
    heard: &Sender<String>,
) -> io::Result<()> {
    let connection = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(connection, tcp);
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        request.extend(byte);
    }
    // The test may be over.
    let _ = heard.send(String::from_utf8_lossy(&request).to_lowercase());
    let reply = match reply {
        Reply::Gated(gate, bytes) => {
            gate.recv().map_err(io::Error::other)?;
            Reply::Answer(bytes)
        }
        other => other,
    };
    match reply {
        Reply::Answer(bytes) | Reply::Gated(_, bytes) => {
            stream.write_all(&bytes)?;
            stream.conn.send_close_notify();
            stream.flush()
        }
        Reply::Cut(bytes) => {
            stream.write_all(&bytes)?;
            stream.flush()
        }
        Reply::Stall(bytes) => {
            stream.write_all(&bytes)?;
            stream.flush()?;
            stream.read_exact(&mut [0])
        }
        Reply::Drip(bytes) => {
            stream.write_all(&bytes)?;
            loop {
                stream.write_all(b"#")?;
                stream.flush()?;
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// The list `l` of one source, whose files are `ca`, the certificate of the server, and `other`.
fn list(source: &str) -> AddressSet {
    let text =
        format!("bind: 127.0.0.1:1\nlists:\n  - name: l\n    sources:\n      - {{{source}}}\n");
    let config = Config::from_yaml(&text, Path::new("test.yaml")).unwrap();
    config.lists[0]
        .build(Path::new("/dir"), &|path| match path.to_str() {
            Some("/dir/ca") => Ok(CERTIFICATE.to_vec()),
            Some("/dir/other") => Ok(OTHER_CERTIFICATE.to_vec()),
            _ => Err(io::Error::other("another path")),
        })
        .unwrap()
}

/// The list of what `server` serves, with `keys` more on its source.
fn served(server: &Server, keys: &str) -> AddressSet {
    list(&format!("http: '{}', ca_file: ca{keys}", server.url()))
}

fn job(list: &AddressSet) -> Job {
    Job::new(Arc::clone(&list.feeds[0]))
}

fn download(job: &mut Job) {
    job.run(&mut |download, validators| fetch(download, validators, LIMITS));
}

/// The failure of the one download of `list`.
fn failure(list: &AddressSet, limits: Limits) -> Failure {
    let download = &list.feeds[0].download;
    fetch(download, &Validators::default(), limits).unwrap_err()
}

fn holds(list: &AddressSet, address: &str) -> bool {
    list.contains(address.parse().unwrap())
}

/// How long until the job runs again, to the second.
fn delay(job: &Job) -> u64 {
    let left = job.due.saturating_duration_since(Instant::now());
    (left + Duration::from_millis(999)).as_secs()
}

/// The value of each series a test records: the sum of a counter, the last of a gauge, the count of a histogram.
#[derive(Clone, Default)]
pub(crate) struct Recorded(Arc<Mutex<BTreeMap<String, f64>>>);

struct Series(String, Recorded);

impl Recorded {
    pub(crate) fn get(&self, series: &str) -> Option<f64> {
        self.0.lock().unwrap().get(series).copied()
    }

    fn series(&self, key: &Key) -> Arc<Series> {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        Arc::new(Series(name, self.clone()))
    }
}

impl Series {
    fn change(&self, change: impl FnOnce(&mut f64)) {
        change(self.1.0.lock().unwrap().entry(self.0.clone()).or_default());
    }
}

impl CounterFn for Series {
    fn increment(&self, value: u64) {
        let value = f64::from(u32::try_from(value).unwrap());
        self.change(|sum| *sum += value);
    }

    fn absolute(&self, _: u64) {
        unreachable!("no counter is set");
    }
}

impl GaugeFn for Series {
    fn increment(&self, _: f64) {
        unreachable!("no gauge is added to");
    }

    fn decrement(&self, _: f64) {
        unreachable!("no gauge is taken from");
    }

    fn set(&self, value: f64) {
        self.change(|last| *last = value);
    }
}

impl HistogramFn for Series {
    fn record(&self, _: f64) {
        self.change(|count| *count += 1.0);
    }
}

impl Recorder for Recorded {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        Counter::from_arc(self.series(key))
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::from_arc(self.series(key))
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::from_arc(self.series(key))
    }
}

/// Runs `test` with its metrics recorded and its logs and spans captured, whatever their level.
fn observed(test: impl FnOnce()) -> (Recorded, String) {
    ask_every_subscriber();
    let log = Log::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(FmtSpan::CLOSE)
        .finish();
    let recorded = Recorded::default();
    tracing::subscriber::with_default(subscriber, || with_local_recorder(&recorded, test));
    (recorded, log.text())
}

// ---------------------------------------------------------------------------------------------------------------
// Downloads.

#[test]
fn a_download_fills_the_list_and_the_next_ones_ask_whether_it_changed() {
    let validators = "ETag: \"one\"\r\nLast-Modified: Mon, 28 Dec 2026 00:00:00 GMT\r\n";
    let server = Server::start(vec![
        answer("200 OK", validators, b"192.0.2.0/24\nnope\n0.0.0.0/0\n"),
        answer("304 Not Modified", "", b""),
        answer("200 OK", "", b"198.51.100.1\n"),
        answer("200 OK", "", b"198.51.100.2\n"),
    ]);
    let list = served(&server, "");
    let mut job = job(&list);
    let (recorded, log) = observed(|| {
        assert!(!holds(&list, "192.0.2.1"), "it starts empty");
        download(&mut job);
        assert!(holds(&list, "192.0.2.1") && holds(&list, "::ffff:192.0.2.1"));
        assert_eq!(delay(&job), 3600);
        let first = server.request();
        assert!(
            first.starts_with("get /list?token=s3cret http/1.1\r\n"),
            "{first}"
        );
        assert!(!first.contains("if-"), "{first}");
        assert!(first.contains("user-agent: foulwaf/"), "{first}");

        download(&mut job);
        assert!(holds(&list, "192.0.2.1"), "a 304 keeps the copy");
        assert_eq!(delay(&job), 3600);
        let second = server.request();
        assert!(second.contains("if-none-match: \"one\"\r\n"), "{second}");
        assert!(
            second.contains("if-modified-since: mon, 28 dec 2026 00:00:00 gmt\r\n"),
            "{second}"
        );

        download(&mut job);
        assert!(holds(&list, "198.51.100.1") && !holds(&list, "192.0.2.1"));
        assert!(server.request().contains("if-none-match"));

        // The third answer had no validators: those of the first are not those of the copy held.
        download(&mut job);
        assert!(holds(&list, "198.51.100.2"));
        assert!(!server.request().contains("if-"));
    });
    let labels = format!("list=l,source={}", server.label());
    for (series, value) in [
        (
            format!("foulwaf_list_fetch_total{{{labels},result=ok}}"),
            3.0,
        ),
        (
            format!("foulwaf_list_fetch_total{{{labels},result=not_modified}}"),
            1.0,
        ),
        (format!("foulwaf_list_fetch_seconds{{{labels}}}"), 4.0),
        (format!("foulwaf_list_fetch_bytes_total{{{labels}}}"), 54.0),
        (
            format!("foulwaf_list_rejected_total{{{labels},reason=invalid}}"),
            1.0,
        ),
        (
            format!("foulwaf_list_rejected_total{{{labels},reason=too_broad}}"),
            1.0,
        ),
        ("foulwaf_list_build_seconds{list=l}".to_owned(), 3.0),
    ] {
        assert_eq!(recorded.get(&series), Some(value), "{series}");
    }
    let since = list.feeds[0].last_success.load(Ordering::Relaxed);
    assert!(since > 1_700_000_000, "{since}");
    // No line but those of the spans: the build is a child of the fetch, which is a root.
    assert_eq!(
        log.matches(" list_fetch{list=l source=").count(),
        7,
        "{log}"
    );
    assert_eq!(log.matches("}:list_build: ").count(), 3, "{log}");
    assert_eq!(log.lines().count(), 7, "{log}");
}

#[test]
fn a_failed_download_keeps_the_copy_and_its_validators() {
    let server = Server::start(vec![
        answer("200 OK", "ETag: \"one\"\r\n", b"192.0.2.1\n"),
        answer(
            "500 Internal Server Error",
            "ETag: \"two\"\r\n",
            b"192.0.2.2\n",
        ),
        answer("200 OK", "ETag: \"three\"\r\n", b""),
        answer(
            "200 OK",
            "ETag: \"four\"\r\n",
            b"<html>\n<p>Sorry</p>\n0.0.0.0/0\n",
        ),
        answer(
            "200 OK",
            "ETag: \"five\"\r\n",
            &b"192.0.2.2 # note\n".repeat(20),
        ),
        answer("304 Not Modified", "", b""),
    ]);
    let list = served(&server, ", max_bytes: 100");
    let mut job = job(&list);
    let (recorded, log) = observed(|| {
        download(&mut job);
        server.request();
        let since = list.feeds[0].last_success.swap(1, Ordering::Relaxed);
        assert!(since > 1);
        // One that succeeded has no first minute: 5 minutes, 10, then every 15.
        for minutes in [5, 10, 15, 15] {
            download(&mut job);
            assert!(holds(&list, "192.0.2.1") && !holds(&list, "192.0.2.2"));
            assert!(server.request().contains("if-none-match: \"one\""));
            assert_eq!(delay(&job), minutes * 60);
            assert_eq!(list.feeds[0].last_success.load(Ordering::Relaxed), 1);
        }
        download(&mut job);
        assert!(server.request().contains("if-none-match: \"one\""));
        assert!(holds(&list, "192.0.2.1"));
        assert_eq!(delay(&job), 3600);
        assert!(list.feeds[0].last_success.load(Ordering::Relaxed) > 1);
    });
    let labels = format!("list=l,source={}", server.label());
    for (result, count) in [("status", 1.0), ("parse", 2.0), ("too_large", 1.0)] {
        let series = format!("foulwaf_list_fetch_total{{{labels},result={result}}}");
        assert_eq!(recorded.get(&series), Some(count), "{series}");
    }
    let rejected = format!("foulwaf_list_rejected_total{{{labels},reason=too_broad}}");
    assert_eq!(recorded.get(&rejected), Some(0.0), "of a body taken only");

    let lines = |level: &str| -> Vec<&str> {
        log.lines()
            .filter(|line| line.contains(level) && !line.contains(" close "))
            .collect()
    };
    let warnings = lines(" WARN ");
    assert_eq!(warnings.len(), 4, "{log}");
    for (line, said) in warnings.iter().zip([
        "reason=the server answered with status 500 failures=1 retry_in=300s",
        "reason=the body gives no address: 0 entries are no address or range, 0 are broader than `min_prefix` failures=2 retry_in=600s",
        "reason=the body gives no address: 2 entries are no address or range, 1 are broader than `min_prefix` failures=3 retry_in=900s",
        "reason=the body is over `max_bytes`, 100 failures=4 retry_in=900s",
    ]) {
        assert!(line.contains(said), "{line}");
        assert!(line.contains(&format!("list=l source={} ", server.label())), "{line}");
    }
    let infos = lines(" INFO ");
    assert_eq!(infos.len(), 1, "{log}");
    assert!(
        infos[0].contains("downloaded again") && infos[0].contains("failures=4"),
        "{log}"
    );
    // What the export of traces keeps a trace for (D171).
    assert!(
        log.contains("error=the server answered with status 500"),
        "{log}"
    );
}

/// A part of the list must not pass for the whole.
#[test]
fn a_body_that_may_be_a_part_keeps_the_copy() {
    let head = |version: &str, headers: &str| {
        format!("HTTP/{version} 200 OK\r\nETag: \"part\"\r\n{headers}\r\n").into_bytes()
    };
    let part = &b"192.0.2.2\n192.0"[..];
    let chunk = &b"f\r\n192.0.2.2\n192.0\r\n"[..];
    let no_end = "the server gives neither the length of the body nor chunks, so a part would pass for the whole";
    let refused = "the HTTP exchange failed";
    let cut = "unexpected end of file";
    for (reply, result, reason) in [
        (
            Reply::Cut([&head("1.1", ""), part].concat()),
            "transport",
            no_end,
        ),
        (
            Reply::Answer([&head("1.1", ""), part].concat()),
            "transport",
            no_end,
        ),
        // `ureq` would read both to the end of the connection, whatever the length says: it must refuse them.
        (
            Reply::Cut([&head("1.0", "Transfer-Encoding: chunked\r\n"), chunk].concat()),
            "transport",
            refused,
        ),
        (
            Reply::Cut(
                [
                    &head("1.1", "Transfer-Encoding: gzip\r\nContent-Length: 15\r\n"),
                    part,
                ]
                .concat(),
            ),
            "transport",
            refused,
        ),
        (
            Reply::Cut([&head("1.1", "Transfer-Encoding: Chunked\r\n"), chunk].concat()),
            "transport",
            cut,
        ),
        (
            Reply::Cut([&head("1.1", "Content-Length: 99\r\n"), part].concat()),
            "transport",
            cut,
        ),
        (
            answer(
                "206 Partial Content",
                "Content-Range: bytes 0-9/99\r\n",
                b"192.0.2.2\n",
            ),
            "status",
            "the server answered with status 206",
        ),
    ] {
        let first = answer("200 OK", "ETag: \"whole\"\r\n", b"192.0.2.1\n192.0.2.3\n");
        let server = Server::start(vec![first, reply]);
        let list = served(&server, "");
        let mut job = job(&list);
        let (recorded, log) = observed(|| {
            download(&mut job);
            download(&mut job);
        });
        assert!(
            holds(&list, "192.0.2.1") && holds(&list, "192.0.2.3"),
            "{log}"
        );
        assert!(!holds(&list, "192.0.2.2"), "{log}");
        assert_eq!(job.validators.etag.as_ref().unwrap(), "\"whole\"");
        assert!(
            log.contains(&format!("reason={reason} failures=1")),
            "{reason}: {log}"
        );
        let failed = format!(
            "foulwaf_list_fetch_total{{list=l,source={},result={result}}}",
            server.label()
        );
        assert_eq!(recorded.get(&failed), Some(1.0), "{log}");
    }
}

#[test]
fn a_304_that_answers_no_condition_is_a_failure() {
    let server = Server::start(vec![answer("304 Not Modified", "", b"")]);
    assert_eq!(failure(&served(&server, ""), LIMITS), Failure::Status(304));
}

#[test]
fn a_body_is_measured_as_it_is_read() {
    let body = b"192.0.2.1\n";
    let chunked = b"6\r\n192.0.\r\n5\r\n2.1\n\n\r\n0\r\n\r\n";
    let too_large = |max: u64| Failure::TooLarge(NonZeroU64::new(max).unwrap());
    for (headers, body, max, expected) in [
        ("", &body[..], 10, None),
        ("", &body[..], 9, Some(too_large(9))),
        ("Transfer-Encoding: chunked\r\n", &chunked[..], 11, None),
        (
            "Transfer-Encoding: chunked\r\n",
            &chunked[..],
            10,
            Some(too_large(10)),
        ),
        ("Content-Length: 10\r\n", &body[..], 9, Some(too_large(9))),
        // Cut short: the list would hold a part of what it should.
        (
            "Content-Length: 11\r\n",
            &body[..],
            99,
            Some(Failure::Io(io::ErrorKind::UnexpectedEof)),
        ),
    ] {
        let server = Server::start(vec![answer("200 OK", headers, body)]);
        let list = served(&server, &format!(", max_bytes: {max}"));
        let fetched = fetch(&list.feeds[0].download, &Validators::default(), LIMITS);
        assert_eq!(fetched.err(), expected, "{headers} {max}");
    }
}

#[test]
fn a_body_that_never_ends_is_left_at_max_bytes() {
    let server = Server::start(vec![Reply::Drip(page(
        "200 OK",
        "Content-Length: 1000000\r\n",
        b"",
    ))]);
    let list = served(&server, ", max_bytes: 5");
    let limits = Limits {
        total: Duration::from_secs(5),
        ..LIMITS
    };
    assert_eq!(
        failure(&list, limits),
        Failure::TooLarge(NonZeroU64::new(5).unwrap())
    );
}

#[test]
fn a_redirect_is_followed_to_https_alone() {
    let target = Server::start(vec![answer("200 OK", "", b"192.0.2.1\n")]);
    let to = |location: String| answer("302 Found", &format!("Location: {location}\r\n"), b"");
    let server = Server::start(vec![to(target.url())]);
    let list = served(&server, "");
    download(&mut job(&list));
    assert!(holds(&list, "192.0.2.1"));

    let server = Server::start(vec![to(target.url().replace("https:", "http:"))]);
    assert_eq!(
        failure(&served(&server, ""), LIMITS),
        Failure::Transport("redirected to a URL that is not https")
    );

    let loops = (0..=MAX_REDIRECTS)
        .map(|_| to("/list".to_owned()))
        .collect();
    let server = Server::start(loops);
    assert_eq!(
        failure(&served(&server, ""), LIMITS),
        Failure::Transport("too many redirects")
    );
}

#[test]
fn a_certificate_is_trusted_by_the_public_roots_or_by_ca_file_alone() {
    let unknown = Failure::Transport("the certificate is of an unknown issuer");
    let server = Server::start(vec![
        answer("200 OK", "", b"192.0.2.1\n"),
        answer("200 OK", "", b"192.0.2.1\n"),
    ]);
    let public = list(&format!("http: '{}'", server.url()));
    assert_eq!(failure(&public, LIMITS), unknown);
    let other = list(&format!("http: '{}', ca_file: other", server.url()));
    assert_eq!(failure(&other, LIMITS), unknown);
    assert!(server.requests.try_recv().is_err(), "nothing was asked");

    let roots = |list: &AddressSet| {
        let agent = agent(&list.feeds[0].download, LIMITS).unwrap();
        agent.config().tls_config().root_certs().clone()
    };
    assert!(matches!(roots(&public), RootCerts::WebPki));
    assert!(matches!(roots(&other), RootCerts::Specific(only) if only.len() == 1));
}

#[test]
fn a_server_that_stalls_or_drips_is_left() {
    let quick = Limits {
        connect: WAIT,
        read: Duration::from_millis(200),
        total: Duration::from_secs(3),
    };
    let head = page("200 OK", "Content-Length: 1000000\r\n", b"192.0.2.1\n");
    for (reply, took_in) in [
        (Reply::Stall(Vec::new()), quick.read..quick.total),
        (Reply::Stall(head.clone()), quick.read..quick.total),
        // Each read is in time.
        (Reply::Drip(head), quick.total..WAIT),
    ] {
        let server = Server::start(vec![reply]);
        let started = Instant::now();
        assert_eq!(
            failure(&served(&server, ""), quick),
            Failure::Transport("timed out")
        );
        let took = started.elapsed();
        assert!(took_in.contains(&took), "{took:?}");
    }
}

#[test]
fn a_server_that_never_answers_the_handshake_is_left() {
    // The system takes the connection, and nobody answers.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let list = list(&format!(
        "http: 'https://{}/a'",
        listener.local_addr().unwrap()
    ));
    let quick = Limits {
        connect: Duration::from_millis(200),
        read: WAIT,
        total: Duration::from_secs(5),
    };
    let started = Instant::now();
    assert_eq!(failure(&list, quick), Failure::Transport("timed out"));
    let took = started.elapsed();
    assert!((quick.connect..quick.total).contains(&took), "{took:?}");

    // No test has a resolver that hangs: that its limit is set is all this checks.
    let agent = agent(&list.feeds[0].download, quick).unwrap();
    assert_eq!(agent.config().timeouts().resolve, Some(quick.connect));
}

#[test]
fn an_error_of_the_transport_has_a_text_of_our_own() {
    let invalid = |error| {
        Failure::from(ureq::Error::Rustls(rustls::Error::InvalidCertificate(
            error,
        )))
    };
    let name = rustls::pki_types::ServerName::try_from("lists.test").unwrap();
    let time = rustls::pki_types::UnixTime::since_unix_epoch(Duration::ZERO);
    let expired = CertificateError::ExpiredContext {
        time,
        not_after: time,
    };
    let another = CertificateError::NotValidForNameContext {
        expected: name,
        presented: Vec::new(),
    };
    for (failure, said) in [
        (
            invalid(CertificateError::Expired),
            "the certificate has expired",
        ),
        (invalid(expired), "the certificate has expired"),
        (
            invalid(CertificateError::NotValidForName),
            "the certificate is for another host",
        ),
        (invalid(another), "the certificate is for another host"),
        (
            invalid(CertificateError::Revoked),
            "the certificate is not valid",
        ),
        (
            ureq::Error::Rustls(rustls::Error::DecryptError).into(),
            "TLS failed",
        ),
        (ureq::Error::HostNotFound.into(), "host not found"),
        (
            ureq::Error::BadUri(SECRET.to_owned()).into(),
            "the HTTP exchange failed",
        ),
        (
            ureq::Error::Io(io::ErrorKind::ConnectionRefused.into()).into(),
            "connection refused",
        ),
    ] {
        assert_eq!(failure.to_string(), said);
        assert_eq!(failure.label(), "transport", "{said}");
    }
}

/// The secret is in the URL of the source and in the target of the redirect.
#[test]
fn no_output_of_a_download_holds_the_secret_of_a_url() {
    let redirect = |scheme: &str| {
        let headers = format!("Location: {scheme}://127.0.0.1:1/{SECRET}?{SECRET}#{SECRET}\r\n");
        answer("302 Found", &headers, SECRET.as_bytes())
    };
    let server = Server::start(vec![
        answer("200 OK", "", b"192.0.2.1\n"),
        answer("404 Not Found", "", SECRET.as_bytes()),
        answer("200 OK", "", SECRET.as_bytes()),
        redirect("http"),
        redirect("https"),
        Reply::Answer(b"nonsense\r\n\r\n".to_vec()),
        // Then it refuses the connection.
    ]);
    let list = served(&server, "");
    let mut job = job(&list);
    let (recorded, log) = observed(|| {
        for _ in 0..7 {
            download(&mut job);
        }
    });
    assert_eq!(log.matches(" WARN ").count(), 6, "{log}");
    assert_eq!(server.requests.try_iter().count(), 6);
    let metrics = format!("{:?}", recorded.0.lock().unwrap());
    assert!(metrics.contains("result=transport"), "{metrics}");
    for output in [&log, &metrics, &format!("{list:?}")] {
        assert!(output.contains(&server.label()), "{output}");
        assert!(
            !output.contains(SECRET) && !output.contains('?'),
            "{output}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The schedule and the thread.

#[test]
fn a_source_is_tried_every_10_s_for_a_minute_then_after_5_10_and_15_minutes() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut schedule = Schedule::new(Duration::from_hours(1));
    schedule.begin(start);
    for seconds in [0, 10, 59] {
        assert_eq!(schedule.failed(at(seconds)), Duration::from_secs(10));
        // The minute is that of the first try.
        schedule.begin(at(seconds));
    }
    for (seconds, minutes) in [(60, 5), (61, 10), (62, 15), (63, 15)] {
        assert_eq!(schedule.failed(at(seconds)), Duration::from_mins(minutes));
        schedule.begin(at(seconds));
    }
    assert_eq!(schedule.failures, 7);
    assert_eq!(schedule.succeeded(), Duration::from_hours(1));
    assert_eq!(schedule.failures, 0);
    // The first minute does not come back, and the delays start over.
    schedule.begin(at(64));
    assert_eq!(schedule.failed(at(64)), Duration::from_mins(5));
    assert_eq!(schedule.failed(at(65)), Duration::from_mins(10));
}

#[test]
fn a_success_ends_the_first_minute() {
    let start = Instant::now();
    let mut schedule = Schedule::new(Duration::from_hours(1));
    schedule.begin(start);
    schedule.succeeded();
    schedule.begin(start);
    assert_eq!(schedule.failed(start), Duration::from_mins(5));
}

#[test]
fn an_interval_shorter_than_the_delay_applies() {
    let start = Instant::now();
    let mut schedule = Schedule::new(Duration::from_mins(7));
    schedule.begin(start);
    assert_eq!(schedule.failed(start), Duration::from_secs(10));
    let later = start + STARTUP;
    assert_eq!(schedule.failed(later), Duration::from_mins(5));
    assert_eq!(schedule.failed(later), Duration::from_mins(7));
    assert_eq!(schedule.failed(later), Duration::from_mins(7));
}

/// What a download of `content` gives.
fn changed(download: &Download, content: &[u8]) -> Answer {
    Answer::Changed {
        held: download.read(content),
        validators: Validators::default(),
        built_in: Duration::ZERO,
    }
}

/// D40.
#[test]
fn a_download_that_panics_is_a_failure_and_the_next_one_runs() {
    let list = list("http: 'https://lists.test/a'");
    let mut job = job(&list);
    let (recorded, log) = observed(|| {
        job.run(&mut |_, _| panic!("a bug"));
        assert_eq!(delay(&job), 10);
        job.run(&mut |download, _| Ok(changed(download, b"192.0.2.1")));
    });
    assert!(holds(&list, "192.0.2.1"));
    let series = "foulwaf_list_fetch_total{list=l,source=https://lists.test/a,result=panic}";
    assert_eq!(recorded.get(series), Some(1.0));
    assert!(log.contains("reason=the download panicked"), "{log}");
}

/// A download may take a minute, which is no part of the delay.
#[test]
fn a_delay_starts_at_the_end_of_the_download() {
    let list = list("http: 'https://lists.test/a'");
    let mut job = job(&list);
    let (started, took) = (Instant::now(), Duration::from_millis(50));
    job.run(&mut move |download, _| {
        thread::sleep(took);
        Ok(changed(download, b"192.0.2.1"))
    });
    assert!(job.due >= started + took + Duration::from_hours(1));
}

/// A reload may come while the old source is being downloaded.
#[test]
fn a_late_download_of_an_old_source_does_not_reach_the_new_one() {
    let old = list("http: 'https://lists.test/a'");
    let mut old_job = job(&old);
    old_job.run(&mut |download, _| Ok(changed(download, b"192.0.2.1")));
    let mut new = list("http: 'https://lists.test/a', interval: 2h");
    new.keep_feeds(slice::from_ref(&old));
    old_job.run(&mut |download, _| Ok(changed(download, b"192.0.2.2")));
    assert!(holds(&old, "192.0.2.2"));
    assert!(holds(&new, "192.0.2.1") && !holds(&new, "192.0.2.2"));
}

/// D40: whatever panics, here the metrics, the thread goes on, and the job waits for its next turn.
#[test]
fn a_panic_outside_the_download_ends_neither_the_thread_nor_the_job() {
    let broken = Recorded::default();
    let poisoned = broken.clone();
    let poisoning = thread::spawn(move || {
        let _held = poisoned.0.lock().unwrap();
        panic!("poisons the lock, so that each metric panics");
    });
    poisoning.join().unwrap_err();

    let lists = [
        list("http: 'https://lists.test/a'"),
        list("http: 'https://lists.test/b', interval: 5m"),
    ];
    let mut job = job(&lists[1]);
    let (_, log) = observed(|| {
        with_local_recorder(&broken, || {
            job.run(&mut |download, _| Ok(changed(download, b"192.0.2.1")));
        });
    });
    assert_eq!(delay(&job), 300, "never over the interval");
    assert!(
        log.contains("the thread that downloads the lists panicked"),
        "{log}"
    );

    let (tell, told) = mpsc::channel();
    let (ran, runs) = mpsc::channel();
    thread::spawn(move || {
        with_local_recorder(&broken, || {
            run(&told, &mut move |download, _| {
                ran.send(download.http.url.label.to_string()).unwrap();
                Ok(changed(download, b"192.0.2.1"))
            });
        });
    });
    let follower = Follower(tell.clone());
    follower.follow(&lists);
    let mut seen = [
        runs.recv_timeout(WAIT).unwrap(),
        runs.recv_timeout(WAIT).unwrap(),
    ];
    seen.sort();
    assert_eq!(seen, ["https://lists.test/a", "https://lists.test/b"]);
    drop(Fetcher(tell));
    assert_eq!(runs.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn a_reload_that_cannot_reach_the_thread_says_so() {
    let (tell, told) = mpsc::channel();
    drop(told);
    let (_, log) = observed(|| Follower(tell).follow(&[]));
    assert!(log.contains(" ERROR ") && log.contains("is gone"), "{log}");
}

#[test]
fn the_thread_outlives_a_panic_and_ends_when_told() {
    let lists = [
        list("http: 'https://lists.test/a'"),
        list("http: 'https://lists.test/b'"),
    ];
    let (tell, told) = mpsc::channel();
    let (ran, runs) = mpsc::channel();
    thread::spawn(move || {
        run(&told, &mut move |download, _| {
            ran.send(download.http.url.label.to_string()).unwrap();
            assert!(!download.http.url.label.ends_with('a'), "a bug");
            Ok(changed(download, b"192.0.2.1"))
        });
    });
    let follower = Follower(tell.clone());
    follower.follow(&lists);
    let mut seen = [
        runs.recv_timeout(WAIT).unwrap(),
        runs.recv_timeout(WAIT).unwrap(),
    ];
    seen.sort();
    assert_eq!(seen, ["https://lists.test/a", "https://lists.test/b"]);
    drop(Fetcher(tell));
    // The thread is gone, and neither was due again.
    assert_eq!(runs.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
    assert!(holds(&lists[1], "192.0.2.1"));
}

#[test]
fn a_feed_that_stays_keeps_its_job_and_the_others_go() {
    let (a, b, c) = (
        list("http: 'https://lists.test/a'"),
        list("http: 'https://lists.test/b'"),
        list("http: 'https://lists.test/c'"),
    );
    let feeds = |lists: &[&AddressSet]| -> Vec<Arc<Feed>> {
        lists
            .iter()
            .map(|list| Arc::clone(&list.feeds[0]))
            .collect()
    };
    let mut jobs = follow(Vec::new(), feeds(&[&a, &b]));
    let due = Instant::now() + Duration::from_mins(9);
    for job in &mut jobs {
        job.due = due;
        job.schedule.failures = 3;
    }
    let jobs = follow(jobs, feeds(&[&c, &b]));
    assert_eq!(jobs.len(), 2);
    assert!(Arc::ptr_eq(&jobs[0].feed, &c.feeds[0]) && Arc::ptr_eq(&jobs[1].feed, &b.feeds[0]));
    assert!(jobs[0].due < due && jobs[0].schedule.failures == 0);
    assert!(jobs[1].due == due && jobs[1].schedule.failures == 3);
}
