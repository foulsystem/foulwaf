// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The error-log lines the runner renders, against Coraza's own (D217), and the regexes of the corpus against the
//! `regex` crate.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_conformance::check::evaluate;
use foulwaf_conformance::log::render;
use foulwaf_conformance::profile::{Paranoia, Profile, RulesDir};
use foulwaf_conformance::request::RawRequest;
use foulwaf_engine::Program;
use regex::Regex;
use serde::Deserialize;

/// A request of the fixture and the lines Coraza v3.9.0 wrote for it.
#[derive(Deserialize)]
struct Case {
    name: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: String,
    lines: Vec<String>,
}

#[derive(Deserialize)]
struct Fixture {
    requests: Vec<Case>,
}

/// The fields of Coraza's line the runner does not render (see `log`'s documentation).
fn without_unrendered_fields(line: &str) -> String {
    let quoted = r#""(?:[^"\\]|\\.)*""#;
    let fields = Regex::new(&format!(
        r"\s?\[(?:file|line|rev|ver|maturity|accuracy|hostname|uri|unique_id|msg_match_\d+|data_match_\d+) {quoted}\]"
    ))
    .expect("compiles");
    fields.replace_all(line, "").into_owned()
}

#[test]
fn the_rendered_lines_are_coraza_lines_without_the_fields_the_engine_lacks() {
    let root = common::root();
    let profile = Profile::load(&root, Paranoia::Pl4).expect("the rule set is readable");
    let program = Program::compile(&profile.sources(), &RulesDir::new(&root)).expect("compiles");
    let fixture: Fixture = serde_json::from_slice(
        &std::fs::read(root.join("conformance/tests/fixtures/coraza-error-log.json"))
            .expect("the fixture is there"),
    )
    .expect("parses");
    for case in fixture.requests {
        let request = RawRequest {
            method: case.method.into_bytes(),
            uri: case.uri.into_bytes(),
            proto: b"HTTP/1.1".to_vec(),
            headers: case
                .headers
                .into_iter()
                .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                .collect(),
            body: case.body.into_bytes(),
        };
        let verdict = evaluate(&program, &request).expect("evaluates");
        let ours: Vec<String> = verdict
            .matched_rules
            .iter()
            .map(|m| render(IpAddr::V4(Ipv4Addr::LOCALHOST), m))
            .collect();
        let coraza: Vec<String> = case
            .lines
            .iter()
            .map(|l| without_unrendered_fields(l))
            .collect();
        assert_eq!(ours, coraza, "{}", case.name);
    }
}

/// Every regex of the corpus, 64 `match_regex` and 42 `no_match_regex`, is one the `regex` crate reads, so no test
/// fails for the syntax of the engine's own regex library.
#[test]
fn every_regex_of_the_corpus_compiles() {
    let (mut matching, mut not_matching) = (0, 0);
    for test in common::corpus().tests() {
        for stage in &test.test.stages {
            let Some(log) = &stage.output.log else {
                continue;
            };
            if let Some(pattern) = &log.match_regex {
                Regex::new(pattern).unwrap_or_else(|e| panic!("{}: {e}", test.id()));
                matching += 1;
            }
            if let Some(pattern) = &log.no_match_regex {
                Regex::new(pattern).unwrap_or_else(|e| panic!("{}: {e}", test.id()));
                not_matching += 1;
            }
        }
    }
    assert_eq!((matching, not_matching), (64, 42));
}
