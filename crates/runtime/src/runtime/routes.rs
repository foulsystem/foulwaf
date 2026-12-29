// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which application a request reaches: its route, then its own name, then the default (D77, D239).
//!
//! The applications differ by the number of rules they hold, which the fake evaluator reports: `a` has one, `b` two,
//! and so on.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use foulwaf_engine::{Connection, RuleProfile};

use super::*;
use crate::request::Evaluation;

pub(super) const WAIT: Duration = Duration::from_secs(10);

/// An application named `name` with `rules` rules of phase 2.
pub(super) fn application(name: &str, rules: usize) -> String {
    let directives: Vec<String> = (1..=rules)
        .map(|id| format!(r#"SecRule ARGS "@rx x" "id:{id},phase:2,pass""#))
        .collect();
    format!(
        "  - name: {name}\n    directives: {:?}\n",
        directives.join("\n")
    )
}

/// A config of the applications `a`, `b` and `c`, and, when `with_d`, `d`, with `extra` before them and `routes`
/// after.
fn text(extra: &str, with_d: bool, routes: &str) -> String {
    let mut text = format!("bind: 127.0.0.1:9000\n{extra}applications:\n");
    for (name, rules) in [("a", 1), ("b", 2), ("c", 3)] {
        text.push_str(&application(name, rules));
    }
    if with_d {
        text.push_str(&application("d", 4));
    }
    text.push_str(routes);
    text
}

/// A runtime that sends the number of rules of the program each evaluation ran.
pub(super) fn start(file: ConfigFile) -> (Runtime, Receiver<usize>) {
    let (ran, rules) = mpsc::channel();
    let ran: Sender<usize> = ran;
    let evaluator: Arc<Evaluator> = Arc::new(
        move |program: &Program, _: &Request, _: Option<Instant>, _: Option<&mut RuleProfile>| {
            ran.send(program.request_ops()).expect("the test listens");
            Ok(Evaluation::default())
        },
    );
    let runtime = Runtime::start_with(file, None, &evaluator).expect("the runtime starts");
    (runtime, rules)
}

pub(super) fn started(text: &str) -> (Runtime, Receiver<usize>) {
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        text.as_bytes().to_vec(),
    )
    .expect("the test config is valid");
    start(file)
}

/// Whether the application `a` denies `client`.
#[cfg(any(feature = "crowdsec", feature = "lists-http"))]
pub(super) fn denied(runtime: &Runtime, client: &str) -> bool {
    let mut request = get(Some("a"), "/");
    request.connection.client_addr = client.parse().unwrap();
    let answer = runtime.submit(request).reply.recv_timeout(WAIT).unwrap();
    answer.unwrap().denial.is_some()
}

#[cfg(any(feature = "crowdsec", feature = "lists-http"))]
pub(super) fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let started = Instant::now();
    while !holds() {
        assert!(started.elapsed() < WAIT, "never: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn get(application: Option<&str>, path: &str) -> Request {
    Request {
        application: application.map(str::to_owned),
        id: "t".to_owned(),
        connection: Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        client_port: 40_000,
        server: ([127, 0, 0, 1], 80).into(),
        method: b"GET".to_vec(),
        uri: path.as_bytes().to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: Vec::new(),
        body: Vec::new(),
        body_truncated: None,
    }
}

/// The rules of the application that evaluated the request, or the failure that answered it without one.
fn reached(runtime: &Runtime, rules: &Receiver<usize>, request: Request) -> Result<usize, String> {
    runtime
        .submit(request)
        .reply
        .recv_timeout(WAIT)
        .unwrap()
        .map_err(|failure| format!("{failure:?}"))?;
    Ok(rules.try_recv().expect("an evaluation ran"))
}

const API_TO_B: &str =
    "routes:\n  - name: api\n    application: b\n    match: {path: {prefix: /api}}\n";

#[test]
fn a_route_wins_over_the_name_the_integration_gave_which_wins_over_the_default() {
    let (runtime, rules) = started(&text("default_application: c\n", false, API_TO_B));
    // The route, whatever the integration named.
    assert_eq!(reached(&runtime, &rules, get(Some("a"), "/api/x")), Ok(2));
    assert_eq!(reached(&runtime, &rules, get(None, "/api/x")), Ok(2));
    // No route: the name, then the default.
    assert_eq!(reached(&runtime, &rules, get(Some("a"), "/")), Ok(1));
    assert_eq!(reached(&runtime, &rules, get(None, "/")), Ok(3));
    assert_eq!(reached(&runtime, &rules, get(Some("nope"), "/")), Ok(3));
}

#[test]
fn a_request_no_route_chose_and_no_name_or_default_reaches_is_refused() {
    let (runtime, rules) = started(&text("", false, API_TO_B));
    assert_eq!(reached(&runtime, &rules, get(None, "/api")), Ok(2));
    assert_eq!(
        reached(&runtime, &rules, get(None, "/")),
        Err(r#"UnknownApplication("")"#.to_owned())
    );
    assert_eq!(
        reached(&runtime, &rules, get(Some("nope"), "/")),
        Err(r#"UnknownApplication("nope")"#.to_owned())
    );
}

#[test]
fn the_first_route_that_matches_chooses() {
    let routes = "routes:
  - name: first
    application: a
    match: {path: {prefix: /x}}
  - name: second
    application: b
    match: {path: {prefix: /x}}
  - name: rest
    application: c
    match: {}
";
    let (runtime, rules) = started(&text("", false, routes));
    assert_eq!(reached(&runtime, &rules, get(None, "/x")), Ok(1));
    assert_eq!(reached(&runtime, &rules, get(None, "/y")), Ok(3));
}

#[test]
fn a_config_without_routes_chooses_as_it_did() {
    let (runtime, rules) = started(&text("default_application: c\n", false, ""));
    assert_eq!(reached(&runtime, &rules, get(Some("b"), "/api")), Ok(2));
    assert_eq!(reached(&runtime, &rules, get(None, "/api")), Ok(3));
}

pub(super) fn write(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_reload_applies_the_new_routes_with_the_applications_they_came_with() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write(&path, &text("default_application: c\n", false, API_TO_B));
    let (runtime, rules) = start(ConfigFile::read(&path).unwrap());
    assert_eq!(reached(&runtime, &rules, get(None, "/api")), Ok(2));
    assert_eq!(reached(&runtime, &rules, get(None, "/new")), Ok(3));

    // One swap brings an application and the route that chooses it.
    let routes = "routes:
  - name: new
    application: d
    match: {path: {prefix: /new}}
";
    write(&path, &text("default_application: c\n", true, routes));
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(reached(&runtime, &rules, get(None, "/new")), Ok(4));
    assert_eq!(reached(&runtime, &rules, get(None, "/api")), Ok(3));

    // Routes alone changed.
    write(
        &path,
        &text(
            "default_application: c\n",
            true,
            "routes:\n  - name: new\n    application: a\n    match: {path: {prefix: /new}}\n",
        ),
    );
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(reached(&runtime, &rules, get(None, "/new")), Ok(1));

    // Routes removed.
    write(&path, &text("default_application: c\n", true, ""));
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(reached(&runtime, &rules, get(None, "/new")), Ok(3));
}

#[test]
fn a_reload_with_a_bad_route_keeps_the_routes_it_had() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write(&path, &text("default_application: c\n", false, API_TO_B));
    let (runtime, rules) = start(ConfigFile::read(&path).unwrap());
    let before = runtime.sha256();

    for routes in [
        "routes:\n  - name: api\n    application: nope\n    match: {path: {prefix: /api}}\n",
        "routes:\n  - name: api\n    application: a\n    match: {path: {regex: '('}}\n",
        "routes:\n  - name: api\n    application: a\n    match: {action: deny}\n",
    ] {
        write(&path, &text("default_application: c\n", false, routes));
        let error = runtime.reload().unwrap_err();
        assert!(matches!(error, LoadError::Config(_)), "{error}");
        assert!(
            error.to_string().contains("api") || error.to_string().contains("action"),
            "{error}"
        );
        assert_eq!(runtime.sha256(), before);
        assert_eq!(reached(&runtime, &rules, get(None, "/api")), Ok(2));
    }
    assert_eq!(runtime.stats().reload_failed, 3);
}

/// D81, D242: the file of a list is an input of the load, and the routes read what the active load read.
#[test]
fn a_route_on_a_list_follows_the_file_of_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    let listed = dir.path().join("office.txt");
    let extra = "default_application: c\nlists: [{name: office, sources: [{file: office.txt}]}]\n";
    let routes = "routes:\n  - {name: office, application: b, match: {client_list: office}}\n";
    write(&path, &text(extra, false, routes));
    write(&listed, "192.0.2.1\n");
    let (runtime, rules) = start(ConfigFile::read(&path).unwrap());
    assert_eq!(reached(&runtime, &rules, get(None, "/")), Ok(3));
    assert!(!runtime.poll().unwrap().changed);

    write(&listed, "192.0.2.1\n127.0.0.0/8\n");
    assert!(runtime.poll().unwrap().changed);
    assert_eq!(reached(&runtime, &rules, get(None, "/")), Ok(2));

    let before = runtime.sha256();
    std::fs::remove_file(&listed).unwrap();
    let error = runtime.poll().unwrap_err();
    assert!(matches!(error, LoadError::List { .. }), "{error}");
    assert_eq!(runtime.sha256(), before);
    assert_eq!(reached(&runtime, &rules, get(None, "/")), Ok(2));
    assert_eq!(runtime.stats().reload_failed, 1);
}

#[test]
fn the_audit_record_names_the_route_that_chose() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let extra = format!(
        "default_application: c\naudit: all\naudit_log: {}\n",
        log.display()
    );
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        text(&extra, false, API_TO_B).into_bytes(),
    )
    .unwrap();
    let runtime = Runtime::start(file).unwrap();
    for path in ["/api", "/"] {
        let reply = runtime
            .submit(get(None, path))
            .reply
            .recv_timeout(WAIT)
            .unwrap();
        assert!(reply.is_ok(), "{reply:?}");
    }
    drop(runtime); // the writer ends once it has written what is queued

    let written = std::fs::read_to_string(&log).unwrap();
    let count = |part: &str| written.lines().filter(|line| line.contains(part)).count();
    assert_eq!(written.lines().count(), 2, "{written}");
    assert_eq!(count(r#""application":"b","route":"api""#), 1, "{written}");
    assert_eq!(count(r#""route""#), 1, "{written}");
}
