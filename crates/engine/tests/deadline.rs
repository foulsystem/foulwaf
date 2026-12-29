// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluation deadline through the public API (D85): where the engine stops, and what the verdict keeps.
//!
//! The deadline is fixed when the transaction is built, so a test that needs it to pass between two phases gives a
//! `BUDGET` and sleeps past it. Phase 1 on these rules takes microseconds; `BUDGET` is what a loaded runner can
//! spare. The tests that wait for a deadline are red, not green, when the runner is too slow: a run under mutation
//! testing or coverage may have to raise `BUDGET`, and the body tests rely on the work taking longer than their 50 ms.
//! Where the deadline falls inside a phase is tested in the engine's own unit tests (`eval::tests::deadline`, the
//! body walks), which build the deadline by hand.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::{Duration, Instant};

use foulwaf_engine::{
    Connection, Interruption, Outcome, Phase, Program, Resolver, Source, Transaction, UniqueId,
};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// How long a deadline that must still be ahead when phase 1 ends is given.
const BUDGET: Duration = Duration::from_millis(200);

/// What a test that waits for a deadline waits: past `BUDGET`.
const PAST_BUDGET: Duration = Duration::from_millis(300);

/// A bound a body walk that stops at its deadline stays far under, and a runner under `ASan` or coverage still meets.
const BOUND: Duration = Duration::from_secs(5);

/// Rule 1 matches in phase 1, rule 2 in phase 2, rule 5 in phase 5; rule 3 denies in phase 1 when the request asks,
/// rules 6 and 8 pick the JSON and XML processors as CRS's 200001 does, and rule 7 reads every text of an XML body.
/// The argument limit is raised so that the XML read, which stops at it (D126), runs into the deadline first.
const RULES: &str = "SecRuleEngine On\n\
SecRequestBodyAccess On\n\
SecRequestBodyLimit 67108864\n\
SecArgumentsLimit 8000000\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,pass,log\"\n\
SecRule REQUEST_HEADERS:X-Deny \"@streq yes\" \"id:3,phase:1,deny,status:403,log\"\n\
SecRule REQUEST_HEADERS:Content-Type \"@streq application/json\" \"id:6,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
SecRule REQUEST_HEADERS:Content-Type \"@streq text/xml\" \"id:8,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,log\"\n\
SecRule XML:/* \"@rx ^y\" \"id:7,phase:2,pass,log\"\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:5,phase:5,pass,log\"\n";

fn program() -> Program {
    let sources = [Source {
        name: "rules.conf",
        text: RULES.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn transaction<'request>(
    program: &'request Program,
    deadline: Option<Instant>,
    headers: &[(&'request [u8], &'request [u8])],
) -> Transaction<'request, 'request> {
    let mut transaction = program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        UniqueId::Absent,
        deadline,
    );
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    for (name, value) in headers {
        transaction.request_header(name, value);
    }
    transaction
}

fn budget() -> Instant {
    Instant::now() + BUDGET
}

#[test]
fn a_deadline_passed_before_phase_1_runs_no_rule() {
    let program = program();
    let mut transaction = transaction(&program, Some(Instant::now()), &[]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::DeadlineExceeded
    );
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert_eq!(verdict.deadline_exceeded, Some(Phase::RequestHeaders));
    assert_eq!(verdict.matched_rules, []);
    assert!(verdict.interruption.is_none());
}

#[test]
fn the_rules_before_the_deadline_keep_their_matches_and_phase_5_does_not_run() {
    let program = program();
    let mut transaction = transaction(&program, Some(budget()), &[]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    sleep(PAST_BUDGET);
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::DeadlineExceeded
    );
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert_eq!(verdict.deadline_exceeded, Some(Phase::RequestBody));
    let ids: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(ids, [1]);
}

/// A caller that goes on after `DeadlineExceeded` gets it again, and the verdict names the phase that stopped first.
#[test]
fn a_passed_deadline_stays_passed_for_every_later_phase() {
    let program = program();
    let mut transaction = transaction(&program, Some(Instant::now()), &[]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::DeadlineExceeded
    );
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::DeadlineExceeded
    );
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert_eq!(verdict.deadline_exceeded, Some(Phase::RequestHeaders));
    assert_eq!(verdict.matched_rules, []);
}

/// The request was inspected and found clean: a deadline that passes only in phase 5 leaves phases 1 and 2 as
/// they were, and the verdict says which phase it stopped.
#[test]
fn a_deadline_passing_only_in_phase_5_is_recorded_as_that_phase() {
    let program = program();
    let mut transaction = transaction(&program, Some(budget()), &[]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    sleep(PAST_BUDGET);
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert_eq!(verdict.deadline_exceeded, Some(Phase::Logging));
    let ids: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(ids, [1, 2]);
}

#[test]
fn an_interruption_before_the_deadline_stands() {
    let program = program();
    let mut transaction = transaction(&program, Some(budget()), &[(b"X-Deny", b"yes")]);
    let interruption = Interruption {
        rule_id: 3,
        status: 403,
        phase: Phase::RequestHeaders,
    };
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Interrupted(interruption)
    );
    sleep(PAST_BUDGET);
    let verdict = transaction.process_logging().expect("the verdict");
    assert_eq!(verdict.interruption, Some(interruption));
    assert_eq!(verdict.deadline_exceeded, Some(Phase::Logging));
}

#[test]
fn a_future_deadline_changes_nothing() {
    let program = program();
    let mut transaction = transaction(
        &program,
        Some(Instant::now() + Duration::from_secs(3600)),
        &[],
    );
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.deadline_exceeded, None);
    let ids: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(ids, [1, 2, 5]);
}

#[test]
fn no_deadline_never_stops_the_transaction() {
    let program = program();
    let mut transaction = transaction(&program, None, &[]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    sleep(Duration::from_millis(5));
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.deadline_exceeded, None);
}

/// The body that was quadratic under D63, where each level scanned the rest of the body: the walk reads it once
/// (D127), and with no deadline it ends at the depth limit at once. The walk's stop at a deadline is pinned by the
/// unit test of `state::json`.
#[test]
fn a_deeply_nested_json_body_is_read_once() {
    let body = vec![b'['; 2 * 1024 * 1024];
    let program = program();
    let start = Instant::now();
    let mut transaction = transaction(&program, None, &[(b"Content-Type", b"application/json")]);
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    transaction
        .request_body_chunk(&body)
        .expect("the body fits");
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    let took = start.elapsed();
    assert!(took < BOUND, "the walk took {took:?}");
}

/// A body of millions of one-value elements: the read runs long enough to pass the deadline and stops at it, or the
/// first check of rule 7 does. The walk's own stop is pinned by the unit test of `state::xml`.
#[test]
fn a_large_xml_body_stops_at_the_deadline() {
    let mut body = b"<r>".to_vec();
    for _ in 0..4_000_000 {
        body.extend_from_slice(b"<a>x</a>");
    }
    body.extend_from_slice(b"</r>");
    let program = program();
    let start = Instant::now();
    let mut transaction = transaction(
        &program,
        Some(start + Duration::from_millis(50)),
        &[(b"Content-Type", b"text/xml")],
    );
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    transaction
        .request_body_chunk(&body)
        .expect("the body fits");
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::DeadlineExceeded
    );
    let took = start.elapsed();
    let verdict = transaction.process_logging().expect("the verdict so far");
    assert_eq!(verdict.deadline_exceeded, Some(Phase::RequestBody));
    assert!(took < BOUND, "the read took {took:?}");
}
