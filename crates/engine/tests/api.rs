//! The public API of `ARCHITECTURE.md` § Engine API, as a caller drives it. Until M0.4 the program compiles nothing
//! and matches nothing.

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{Connection, Program, Resolver, Source};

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
    let program = Program::compile(&sources, &NoFiles).expect("the stub compiles anything");
    let mut transaction = program.transaction(Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_port: 40_000,
        server_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port: 80,
    });
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    assert!(transaction.process_request_headers().is_none());
    transaction
        .request_body_chunk(b"a=b")
        .expect("under the limit");
    transaction.request_body_truncated();
    assert!(
        transaction
            .process_request_body()
            .expect("body ok")
            .is_none()
    );
    let verdict = transaction.process_logging();
    assert_eq!(verdict.matched_rules.len(), 0);
    assert_eq!(verdict.inbound_anomaly_score, 0);
}
