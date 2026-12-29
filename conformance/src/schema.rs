// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The go-ftw YAML test format, as the CRS regression corpus uses it.
//!
//! The structs mirror `ftw-tests-schema v3.0.1:types/types.go` (`FTWTest` :20, `Test` :107, `Stage` :320,
//! `Input` :362, `Output` :552, `Log` :617), cut down to the keys the corpus uses at CRS v4.32.0. They are strict:
//! an unknown key fails the parse, so a CRS bump that changes the format is caught here and not as a silent
//! change in what the runner sends. Defaults and header completion are not applied here (see `request`).

use std::collections::BTreeMap;

use serde::Deserialize;

/// One test file: `<rule id>.yaml`, the tests of one rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestFile {
    /// Who wrote the file and what it tests.
    pub meta: Meta,
    /// The rule the tests target. Not always a rule that exists: `999999` stands for the common exceptions.
    pub rule_id: u32,
    /// The tests, in file order.
    pub tests: Vec<Test>,
}

/// The `meta` block of a test file. Informational only.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// The authors, as one string.
    pub author: Option<String>,
    /// What the tests of the file cover.
    pub description: Option<String>,
}

/// One test: a request sequence and what it must (not) trigger. Its id is `<rule_id>-<test_id>`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Test {
    /// The id of the test, relative to the file's `rule_id`.
    pub test_id: u32,
    /// What the test targets.
    pub desc: Option<String>,
    /// The requests to send, in order. A test passes when every stage does.
    pub stages: Vec<Stage>,
}

/// One request and its expectations.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    /// The request.
    pub input: Input,
    /// The expectations.
    pub output: Output,
}

/// The request of a stage. Absent keys take go-ftw's defaults when the runner builds the request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// The host go-ftw connects to. Not used in-process.
    pub dest_addr: Option<String>,
    /// The port go-ftw connects to.
    pub port: Option<u16>,
    /// The method. Default `GET`.
    pub method: Option<String>,
    /// The request target. Default `/`.
    pub uri: Option<String>,
    /// The protocol in the request line. Default `HTTP/1.1`.
    pub version: Option<String>,
    /// The headers, sent in the order of their names (go-ftw sorts them).
    pub headers: Option<BTreeMap<String, String>>,
    /// The body. May hold the template `{{ "<text>" | repeat <n> }}`.
    pub data: Option<String>,
    /// The whole request, base64-encoded: overrides every other key.
    pub encoded_request: Option<String>,
    /// Whether go-ftw adds `Connection`, `Content-Length` and `Content-Type`. Default `true`.
    pub autocomplete_headers: Option<bool>,
    /// The deprecated inverse of `autocomplete_headers`.
    pub stop_magic: Option<bool>,
}

/// What a stage expects.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// The expectations on the rules that matched.
    pub log: Option<Log>,
    /// The HTTP status of the response. Not checked before interruptions exist (M0.8).
    pub status: Option<u16>,
    /// The test expects the connection to fail, not an answer.
    pub expect_error: Option<bool>,
    /// go-ftw retries the stage once, to work around a log race. Meaningless in-process.
    pub retry_once: Option<bool>,
}

/// What a stage expects of the log.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// Rule ids that must have matched.
    pub expect_ids: Option<Vec<u32>>,
    /// Rule ids that must not have matched.
    pub no_expect_ids: Option<Vec<u32>>,
    /// A regex a line of the log must match; the runner renders the lines (D217).
    pub match_regex: Option<String>,
    /// A regex the log must not match.
    pub no_match_regex: Option<String>,
}

/// Parses the text of one test file. A file that holds only comments and `---` markers has no tests: `Ok(None)`
/// (`920539.yaml` is one, kept for the linter).
///
/// # Errors
///
/// Returns the parse error when the text is not YAML or does not match the schema, unknown keys included.
pub fn parse(text: &str) -> Result<Option<TestFile>, serde_saphyr::Error> {
    let is_empty = text
        .lines()
        .map(str::trim)
        .all(|line| line.is_empty() || line == "---" || line.starts_with('#'));
    if is_empty {
        return Ok(None);
    }
    serde_saphyr::from_str(text).map(Some)
}
