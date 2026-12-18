//! The public API of `ARCHITECTURE.md` § Engine API, as a caller drives it. A program with no rule matches nothing.

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{Connection, Outcome, Program, Resolver, Source};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

const fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn a_program_is_shared_between_threads() {
    assert_send_sync::<Program>();
}

#[test]
fn a_request_runs_through_every_step_and_matches_nothing() {
    let sources = [Source {
        name: "rules.conf",
        text: b"SecRuleEngine On\n",
    }];
    let program = Program::compile(&sources, &NoFiles).expect("an empty rule set compiles");
    let mut transaction = program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            client_port: 40_000,
            server_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            server_port: 80,
        },
        None,
    );
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    transaction
        .request_body_chunk(b"a=b")
        .expect("under the limit");
    transaction
        .request_body_truncated(3)
        .expect("under the limit");
    assert_eq!(
        transaction.process_request_body().expect("body ok"),
        Outcome::Continue
    );
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.matched_rules.len(), 0);
    assert_eq!(verdict.blocking_anomaly_score, 0);
}
