//! The `http` sources of a running agent: what a start, a reload and a stop do to them (D81, D243).

use std::path::Path;

use metrics::with_local_recorder;

use super::routes::{application, get, start, write};
use super::*;
use crate::fetch::tests::{CERTIFICATE, OTHER_CERTIFICATE, Reply, Server, WAIT, answer, page};
use crate::testmetrics::Recorded;

/// A config in `dir` of the application `a`, of `rules` rules, that denies the list `l` of `sources`.
fn text(rules: usize, sources: &str) -> String {
    format!(
        "bind: 127.0.0.1:9000\nlists:\n  - name: l\n    sources: [{sources}]\ndeny: {{lists: l}}\napplications:\n{}",
        application("a", rules)
    )
}

fn source(server: &Server) -> String {
    format!("{{http: '{}', ca_file: ca.pem}}", server.url())
}

/// Writes the config and what it names, and says where it is.
fn written(dir: &Path, text: &str) -> std::path::PathBuf {
    std::fs::write(dir.join("ca.pem"), CERTIFICATE).unwrap();
    write(&dir.join("file"), "203.0.113.1\n");
    let path = dir.join("foulwaf.yaml");
    write(&path, text);
    path
}

fn denied(runtime: &Runtime, client: &str) -> bool {
    let mut request = get(Some("a"), "/");
    request.connection.client_addr = client.parse().unwrap();
    let answer = runtime.submit(request).reply.recv_timeout(WAIT).unwrap();
    answer.unwrap().denial.is_some()
}

fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let started = Instant::now();
    while !holds() {
        assert!(started.elapsed() < WAIT, "never: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The value of the gauge `name` of the source of `server`.
fn gauge(runtime: &Runtime, name: &str, server: &Server) -> Option<f64> {
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || runtime.gauges().publish());
    recorded.get(&format!(
        "{name}{{list=l,source=https://{}/list}}",
        server.addr
    ))
}

const ENTRIES: &str = "foulwaf_list_entries";
const LAST_SUCCESS: &str = "foulwaf_list_last_success_timestamp_seconds";

#[test]
fn a_start_does_not_wait_for_a_download_which_then_denies() {
    let dir = tempfile::tempdir().unwrap();
    let (open, gate) = mpsc::channel();
    let body = page("200 OK", "", b"192.0.2.0/24\n198.51.100.1\n");
    let server = Server::start(vec![Reply::Gated(gate, body)]);
    let sources = format!("{{file: file}}, {}", source(&server));
    let path = written(dir.path(), &text(1, &sources));
    let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
    server.requests.recv_timeout(WAIT).unwrap();
    assert!(
        denied(&runtime, "203.0.113.1"),
        "the file is there from the start"
    );
    assert!(!denied(&runtime, "192.0.2.1"));
    assert_eq!(gauge(&runtime, ENTRIES, &server), Some(0.0));
    assert_eq!(gauge(&runtime, LAST_SUCCESS, &server), Some(0.0));
    open.send(()).unwrap();
    eventually("the list denies", || denied(&runtime, "192.0.2.1"));
    assert!(denied(&runtime, "203.0.113.1") && !denied(&runtime, "203.0.113.2"));
    assert_eq!(gauge(&runtime, ENTRIES, &server), Some(2.0));
    eventually("the success is told", || {
        gauge(&runtime, LAST_SUCCESS, &server) > Some(1_700_000_000.0)
    });
}

#[test]
fn a_reload_keeps_a_source_that_is_the_same_and_drops_one_that_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let first = Server::start(vec![
        answer("200 OK", "", b"192.0.2.1\n"),
        answer("200 OK", "", b"192.0.2.9\n"),
    ]);
    let path = written(dir.path(), &text(1, &source(&first)));
    let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
    eventually("the list denies", || denied(&runtime, "192.0.2.1"));

    // The application changes, and a file comes beside the source, which is the same.
    write(
        &path,
        &text(2, &format!("{}, {{file: file}}", source(&first))),
    );
    assert!(runtime.reload().unwrap().changed);
    assert!(denied(&runtime, "192.0.2.1") && denied(&runtime, "203.0.113.1"));

    // A refused reload changes nothing, whatever it says of the source.
    let second = Server::start(vec![answer("200 OK", "", b"192.0.2.2\n")]);
    write(
        &path,
        &text(2, &source(&second)).replace("id:1,", "id:nope,"),
    );
    runtime.reload().unwrap_err();
    assert!(denied(&runtime, "192.0.2.1"));

    // Another URL is another source: nothing of the old one stays.
    write(&path, &text(2, &source(&second)));
    assert!(runtime.reload().unwrap().changed);
    assert!(!denied(&runtime, "192.0.2.1"));
    eventually("the new source denies", || denied(&runtime, "192.0.2.2"));
    assert_eq!(gauge(&runtime, ENTRIES, &first), None);
    assert_eq!(gauge(&runtime, ENTRIES, &second), Some(1.0));

    write(&path, &text(2, "{file: file}"));
    assert!(runtime.reload().unwrap().changed);
    assert!(!denied(&runtime, "192.0.2.2") && denied(&runtime, "203.0.113.1"));
    assert_eq!(gauge(&runtime, ENTRIES, &second), None);
    // One request each: no reload made another, and the refused one made none.
    assert_eq!(first.requests.try_iter().count(), 1);
    assert_eq!(second.requests.try_iter().count(), 1);
}

#[test]
fn a_download_that_ends_after_a_reload_fills_the_source_it_is_of_alone() {
    let dir = tempfile::tempdir().unwrap();
    let body = page("200 OK", "", b"192.0.2.1\n");
    for same in [true, false] {
        let (open, gate) = mpsc::channel();
        let server = Server::start(vec![
            Reply::Gated(gate, body.clone()),
            answer("200 OK", "", b"192.0.2.2\n"),
        ]);
        let path = written(dir.path(), &text(1, &source(&server)));
        let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
        server.requests.recv_timeout(WAIT).unwrap();
        let sources = if same {
            source(&server)
        } else {
            source(&server).replace("ca_file", "interval: 2h, ca_file")
        };
        write(&path, &text(2, &sources));
        assert!(runtime.reload().unwrap().changed);
        assert!(!denied(&runtime, "192.0.2.1"));
        open.send(()).unwrap();
        let (held, not_held) = if same {
            ("192.0.2.1", "192.0.2.2")
        } else {
            ("192.0.2.2", "192.0.2.1")
        };
        eventually("the source of the new config denies", || {
            denied(&runtime, held)
        });
        assert!(!denied(&runtime, not_held), "same: {same}");
        assert_eq!(server.requests.try_iter().count(), usize::from(!same));
    }
}

/// A deny list must not open for a change of how it is downloaded.
#[test]
fn a_reload_that_changes_how_a_source_is_downloaded_keeps_its_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let (open, gate) = mpsc::channel();
    let server = Server::start(vec![
        answer("200 OK", "ETag: \"one\"\r\n", b"192.0.2.1\n"),
        Reply::Gated(gate, page("200 OK", "", b"192.0.2.2\n")),
    ]);
    let path = written(dir.path(), &text(1, &source(&server)));
    let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
    eventually("the success is told", || {
        gauge(&runtime, LAST_SUCCESS, &server) > Some(0.0)
    });
    let since = gauge(&runtime, LAST_SUCCESS, &server);
    server.requests.recv_timeout(WAIT).unwrap();

    let sources = source(&server).replace("ca_file", "interval: 2h, ca_file");
    write(&path, &text(1, &sources));
    assert!(runtime.reload().unwrap().changed);
    // The new schedule starts at once, and asks for the whole list.
    let request = server.requests.recv_timeout(WAIT).unwrap();
    assert!(!request.contains("if-none-match"), "{request}");
    assert!(denied(&runtime, "192.0.2.1"));
    assert_eq!(gauge(&runtime, ENTRIES, &server), Some(1.0));
    assert_eq!(gauge(&runtime, LAST_SUCCESS, &server), since);

    open.send(()).unwrap();
    eventually("the new download denies", || denied(&runtime, "192.0.2.2"));
    assert!(!denied(&runtime, "192.0.2.1"));
}

#[test]
fn a_stop_waits_for_no_download() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(vec![Reply::Stall(Vec::new())]);
    let path = written(dir.path(), &text(1, &source(&server)));
    let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
    server.requests.recv_timeout(WAIT).unwrap();
    let started = Instant::now();
    drop(runtime);
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// D31: a change of its content is a reload, which keeps the addresses the old one let in.
#[test]
fn ca_file_is_an_input_of_the_load() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(vec![answer("200 OK", "", b"192.0.2.1\n")]);
    let path = written(dir.path(), &text(1, &source(&server)));
    let (runtime, _rules) = start(ConfigFile::read(&path).unwrap());
    eventually("the list denies", || denied(&runtime, "192.0.2.1"));
    assert!(!runtime.poll().unwrap().changed);
    std::fs::write(dir.path().join("ca.pem"), "nothing").unwrap();
    runtime.poll().unwrap_err();
    assert!(
        denied(&runtime, "192.0.2.1"),
        "a refused reload changes nothing"
    );
    std::fs::write(dir.path().join("ca.pem"), OTHER_CERTIFICATE).unwrap();
    assert!(runtime.poll().unwrap().changed);
    // The server is no longer trusted: its download fails.
    assert!(denied(&runtime, "192.0.2.1"));
}

#[test]
fn a_check_reads_ca_file_and_downloads_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(vec![answer("200 OK", "", b"192.0.2.1\n")]);
    let path = written(dir.path(), &text(1, &source(&server)));
    let check =
        || Runtime::check(&ConfigFile::read(&path).unwrap()).map_err(|error| error.to_string());
    assert_eq!(check(), Ok(Vec::new()));

    let bad_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for (ca, said) in [
        ("", "`ca_file` holds no certificate"),
        (
            "-----BEGIN CERTIFICATE-----\n",
            "`ca_file` is not valid PEM",
        ),
        (
            bad_certificate,
            "`ca_file` holds a certificate that is not valid",
        ),
    ] {
        write(&dir.path().join("ca.pem"), ca);
        let error = check().unwrap_err();
        assert_eq!(
            error,
            format!("list \"l\": \"https://{}/list\": {said}", server.addr)
        );
    }
    std::fs::remove_file(dir.path().join("ca.pem")).unwrap();
    let error = check().unwrap_err();
    assert!(
        error.starts_with("list \"l\": cannot read ") && error.contains("ca.pem"),
        "{error}"
    );

    write(&path, &text(1, "{http: 'https://a[b/c?s3cret'}"));
    assert_eq!(
        check().unwrap_err(),
        "list \"l\": \"https://a[b/c\": the URL is not valid"
    );
    thread::sleep(Duration::from_millis(50));
    assert!(server.requests.try_recv().is_err());
}
