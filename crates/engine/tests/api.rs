// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The public API of `ARCHITECTURE.md` § Engine API, as a caller drives it. A program with no rule matches nothing.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{Connection, Outcome, Program, Resolver, Source, UniqueId};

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
        },
        UniqueId::Absent,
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

/// The rules that matched, each with its message, in a transaction opened with `id`.
fn matched_with(id: UniqueId<'_>) -> Vec<(u32, Vec<u8>)> {
    let sources = [Source {
        name: "rules.conf",
        text: b"SecRuleEngine On\n\
            SecRule UNIQUE_ID \"@streq abc-1\" \"id:1,phase:1,pass,log,msg:'id %{UNIQUE_ID}'\"\n\
            SecRule &UNIQUE_ID \"@eq 1\" \"id:2,phase:1,pass,log,chain\"\n\
            SecRule UNIQUE_ID \"@streq \"\n",
    }];
    let program = Program::compile(&sources, &NoFiles).expect("the rules compile");
    let mut transaction = program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        id,
        None,
    );
    transaction.request_line(b"GET", b"/", b"HTTP/1.1");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let verdict = transaction.process_logging().expect("phase 5");
    verdict
        .matched_rules
        .into_iter()
        .map(|rule| (rule.id, rule.msg))
        .collect()
}

/// D228: `UNIQUE_ID` is the id the caller opens the transaction with, as a target and in a macro.
#[test]
fn unique_id_is_the_id_the_transaction_is_opened_with() {
    assert_eq!(
        matched_with(UniqueId::Of(b"abc-1")),
        [(1, b"id abc-1".to_vec())]
    );
    assert_eq!(matched_with(UniqueId::Of(b"abc-10")), []);
}

/// D228: without an id `UNIQUE_ID` is one empty value, as with an empty id.
#[test]
fn unique_id_is_empty_when_the_caller_says_it_has_none() {
    assert_eq!(matched_with(UniqueId::Absent), [(2, Vec::new())]);
    assert_eq!(matched_with(UniqueId::Of(b"")), [(2, Vec::new())]);
}
