//! The evaluation deadline through the public API (D85): where the engine stops, and what the verdict keeps.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use foulwaf_engine::{Connection, Error, Program, Resolver, Source, Transaction};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// Rule 1 matches in phase 1, rule 2 in phase 2, rule 5 in phase 5; rule 3 denies in phase 1 when the request asks,
/// and rule 6 picks the JSON processor as CRS's 200001 does.
const RULES: &str = "SecRuleEngine On\n\
SecRequestBodyAccess On\n\
SecRequestBodyLimit 4194304\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,pass,log\"\n\
SecRule REQUEST_HEADERS:X-Deny \"@streq yes\" \"id:3,phase:1,deny,status:403,log\"\n\
SecRule REQUEST_HEADERS:Content-Type \"@streq application/json\" \"id:6,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,log\"\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:5,phase:5,pass,log\"\n";

fn program() -> Program {
    let sources = [Source {
        name: "rules.conf",
        text: RULES.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn transaction<'a>(program: &'a Program, headers: &[(&'a [u8], &'a [u8])]) -> Transaction<'a, 'a> {
    let mut transaction = program.transaction(Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_port: 40_000,
        server_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port: 80,
    });
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    for (name, value) in headers {
        transaction.request_header(name, value);
    }
    transaction
}

#[test]
fn a_deadline_passed_before_phase_1_runs_no_rule() {
    let program = program();
    let mut transaction = transaction(&program, &[]);
    transaction.set_deadline(Instant::now());
    assert!(matches!(
        transaction.process_request_headers(),
        Err(Error::DeadlineExceeded)
    ));
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert!(verdict.deadline_exceeded);
    assert_eq!(verdict.matched_rules, []);
    assert!(verdict.interruption.is_none());
}

#[test]
fn the_rules_before_the_deadline_keep_their_matches_and_phase_5_does_not_run() {
    let program = program();
    let mut transaction = transaction(&program, &[]);
    transaction.process_request_headers().expect("phase 1");
    transaction.set_deadline(Instant::now());
    assert!(matches!(
        transaction.process_request_body(),
        Err(Error::DeadlineExceeded)
    ));
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert!(verdict.deadline_exceeded);
    let ids: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(ids, [1]);
}

#[test]
fn an_interruption_before_the_deadline_stands() {
    let program = program();
    let mut transaction = transaction(&program, &[(b"X-Deny", b"yes")]);
    transaction.process_request_headers().expect("phase 1");
    transaction.set_deadline(Instant::now());
    let verdict = transaction.process_logging().expect("the verdict");
    let interruption = verdict.interruption.expect("rule 3 denied");
    assert_eq!((interruption.rule_id, interruption.status), (3, 403));
}

#[test]
fn a_future_deadline_changes_nothing() {
    let program = program();
    let mut transaction = transaction(&program, &[]);
    transaction.set_deadline(Instant::now() + Duration::from_secs(3600));
    transaction.process_request_headers().expect("phase 1");
    transaction.process_request_body().expect("phase 2");
    let verdict = transaction.process_logging().expect("phase 5");
    assert!(!verdict.deadline_exceeded);
    let ids: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(ids, [1, 2, 5]);
}

/// The quadratic JSON body of `docs/TODECIDE.md`: each level scans the rest of the body, so the walk reads the
/// clock once per level and stops within a level of the deadline.
#[test]
fn a_deeply_nested_json_body_stops_at_the_deadline() {
    let body = vec![b'['; 2 * 1024 * 1024];
    let program = program();
    let mut transaction = transaction(&program, &[(b"Content-Type", b"application/json")]);
    transaction.process_request_headers().expect("phase 1");
    transaction
        .request_body_chunk(&body)
        .expect("the body fits");
    let start = Instant::now();
    transaction.set_deadline(start + Duration::from_millis(10));
    assert!(matches!(
        transaction.process_request_body(),
        Err(Error::DeadlineExceeded)
    ));
    let took = start.elapsed();
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert!(verdict.deadline_exceeded);
    assert!(took < Duration::from_secs(1), "the walk took {took:?}");
}
