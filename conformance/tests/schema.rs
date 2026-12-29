// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The go-ftw YAML schema against the pinned corpus and against fixtures for the cases the corpus does not have.

mod common;

use foulwaf_conformance::corpus::TestId;
use foulwaf_conformance::schema;

#[test]
fn the_whole_corpus_parses_strictly() {
    let corpus = common::corpus();
    // 337 files with tests and `920539.yaml`, which holds only comments.
    assert_eq!(corpus.files().len(), 337);
    assert_eq!(
        corpus.empty_files(),
        ["REQUEST-920-PROTOCOL-ENFORCEMENT/920539.yaml"]
    );
    assert_eq!(corpus.tests().count(), 5516);
}

#[test]
fn test_ids_are_unique() {
    let mut ids: Vec<TestId> = common::corpus().tests().map(|t| t.id()).collect();
    ids.sort();
    let all = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), all);
}

#[test]
fn a_test_id_round_trips() {
    let id: TestId = "920100-4".parse().expect("parses");
    assert_eq!((id.rule_id, id.test_id), (920_100, 4));
    assert_eq!(id.to_string(), "920100-4");
    assert!("920100".parse::<TestId>().is_err());
    assert!("a-1".parse::<TestId>().is_err());
}

#[test]
fn an_unknown_key_fails_the_parse() {
    let yaml = "meta: {}\nrule_id: 1\ntests:\n  - test_id: 1\n    stages:\n      - input:\n          uri: /\n          isolated: true\n        output: {}\n";
    let err = schema::parse(yaml).expect_err("`isolated` is not in the corpus's schema");
    assert!(err.to_string().contains("isolated"), "{err}");
}

#[test]
fn a_file_of_comments_has_no_tests() {
    assert!(
        schema::parse("---\n# nothing here\n")
            .expect("parses")
            .is_none()
    );
}

#[test]
fn every_key_of_a_stage_is_read() {
    let yaml = r"
meta:
  author: someone
  description: all the keys
rule_id: 100
tests:
  - test_id: 2
    desc: both header controls
    stages:
      - input:
          dest_addr: 127.0.0.1
          port: 8080
          method: POST
          uri: /post
          version: HTTP/1.1
          headers:
            Host: localhost
          data: a=b
          stop_magic: true
          autocomplete_headers: false
        output:
          status: 403
          retry_once: true
          log:
            expect_ids: [100, 101]
            no_expect_ids: [102]
            match_regex: x
            no_match_regex: y
";
    let file = schema::parse(yaml).expect("parses").expect("has tests");
    assert_eq!(file.rule_id, 100);
    let stage = &file.tests[0].stages[0];
    assert_eq!(stage.input.port, Some(8080));
    assert_eq!(stage.input.stop_magic, Some(true));
    assert_eq!(stage.output.status, Some(403));
    let log = stage.output.log.as_ref().expect("log");
    assert_eq!(log.expect_ids.as_deref(), Some([100, 101].as_slice()));
}

#[test]
fn an_encoded_request_of_the_corpus_is_read() {
    let corpus = common::corpus();
    let test = corpus
        .tests()
        .find(|t| t.id() == "920290-4".parse().expect("id"))
        .expect("920290-4 is in the suite");
    let input = &test.test.stages[0].input;
    assert_eq!(
        input.encoded_request.as_deref(),
        Some("R0VUIC8gSFRUUC8xLjANCkhvc3Q6DQoNCg==")
    );
}
