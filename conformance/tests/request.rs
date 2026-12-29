// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The runner's request building against go-ftw's behaviour (`go-ftw v2.8.0`), with the corpus's own cases.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;

use foulwaf_conformance::request::{BuildError, RawRequest, build};
use foulwaf_conformance::schema::{self, Input};

/// The `input` of a one-stage test written as the inline YAML of the stage's input keys.
fn input(keys: &str) -> Input {
    let mut indented = String::new();
    for line in keys.lines() {
        indented.push_str("          ");
        indented.push_str(line);
        indented.push('\n');
    }
    let yaml = format!(
        "meta: {{}}\nrule_id: 1\ntests:\n  - test_id: 1\n    stages:\n      - input:\n{indented}        output: {{}}\n"
    );
    let mut file = schema::parse(&yaml).expect("parses").expect("has tests");
    file.tests.remove(0).stages.remove(0).input
}

fn header<'request>(request: &'request RawRequest, name: &str) -> Option<&'request [u8]> {
    request
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v.as_slice())
}

#[test]
fn defaults_and_completion() {
    let request = build(&input("headers:\n  Host: localhost")).expect("builds");
    assert_eq!(request.method, b"GET");
    assert_eq!(request.uri, b"/");
    assert_eq!(request.proto, b"HTTP/1.1");
    assert_eq!(header(&request, "Connection"), Some(b"close".as_slice()));
    // A GET without a body gets no Content-Length.
    assert_eq!(header(&request, "Content-Length"), None);
    assert_eq!(request.body.len(), 0);
}

#[test]
fn a_post_gets_a_length_and_an_encoded_form() {
    let request = build(&input(
        "method: POST\nheaders:\n  Host: localhost\ndata: \"a b=c&d=<e>\"",
    ))
    .expect("builds");
    assert_eq!(
        header(&request, "Content-Type"),
        Some(b"application/x-www-form-urlencoded".as_slice())
    );
    assert_eq!(request.body, b"a+b=c&d=%3Ce%3E");
    assert_eq!(header(&request, "Content-Length"), Some(b"15".as_slice()));
}

#[test]
fn an_encoded_form_is_left_alone() {
    let request = build(&input("method: POST\ndata: \"a=%3Cb%3E\"")).expect("builds");
    assert_eq!(request.body, b"a=%3Cb%3E");
}

#[test]
fn a_post_without_a_body_still_gets_a_length() {
    let request = build(&input("method: POST")).expect("builds");
    assert_eq!(header(&request, "Content-Length"), Some(b"0".as_slice()));
}

#[test]
fn stop_magic_and_autocomplete_headers_stop_the_completion() {
    for keys in ["stop_magic: true", "autocomplete_headers: false"] {
        let request = build(&input(&format!("method: POST\ndata: x\n{keys}"))).expect("builds");
        assert_eq!(request.headers, [], "{keys}");
        assert_eq!(request.body, b"x", "{keys}");
    }
}

#[test]
fn autocomplete_headers_wins_over_stop_magic() {
    let request = build(&input(
        "method: POST\nstop_magic: true\nautocomplete_headers: true",
    ))
    .expect("builds");
    assert!(header(&request, "Content-Length").is_some());
}

#[test]
fn a_multipart_body_gets_crlf_line_ends() {
    let request = build(&input(
        "method: POST\nheaders:\n  Content-Type: \"multipart/form-data; boundary=b\"\ndata: \"--b\\nx\\n--b--\\n\"",
    ))
    .expect("builds");
    assert_eq!(request.body, b"--b\r\nx\r\n--b--\r\n");
}

#[test]
fn the_repeat_template_expands() {
    let request = build(&input("method: POST\nheaders:\n  Content-Type: text/plain\ndata: \"{{ \\\"ab\\\" | repeat 3 }}c\"")).expect("builds");
    assert_eq!(request.body, b"abababc");
}

#[test]
fn another_template_is_refused() {
    let err = build(&input("method: POST\ndata: \"{{ .Env.X }}\"")).expect_err("not supported");
    assert!(matches!(err, BuildError::UnsupportedTemplate(_)), "{err}");
}

#[test]
fn a_template_past_the_bound_is_refused() {
    for count in ["1048577", "18446744073709551615"] {
        let yaml = format!("method: POST\ndata: \"{{{{ \\\"a\\\" | repeat {count} }}}}\"");
        let err = build(&input(&yaml)).expect_err("too large");
        assert!(
            matches!(err, BuildError::TemplateTooLarge),
            "{count}: {err}"
        );
    }
}

#[test]
fn data_and_encoded_request_together_are_refused() {
    let err =
        build(&input("data: x\nencoded_request: R0VUIC8gSFRUUC8xLjANCg0K")).expect_err("refused");
    assert!(matches!(err, BuildError::DataAndEncodedRequest));
}

#[test]
fn a_raw_line_break_in_a_header_is_refused() {
    let err = build(&input("headers:\n  X: \"a\\rb\"")).expect_err("refused");
    assert!(matches!(err, BuildError::LineBreakInHeader(_)));
}

#[test]
fn an_encoded_request_is_the_request() {
    // 920290-4: `GET / HTTP/1.0`, a `Host` header with no value, and no body.
    let request = build(&input(
        "encoded_request: \"R0VUIC8gSFRUUC8xLjANCkhvc3Q6DQoNCg==\"",
    ))
    .expect("builds");
    assert_eq!(request.method, b"GET");
    assert_eq!(request.uri, b"/");
    assert_eq!(request.proto, b"HTTP/1.0");
    assert_eq!(request.headers, [(b"Host".to_vec(), Vec::new())]);
    assert_eq!(request.body.len(), 0);
}

#[test]
fn an_encoded_request_keeps_a_bare_cr_in_a_header() {
    // 921140-1: `SomeHeader: Headerdata\rInjectedHeader: ...` is one header to the transport.
    let request = build(&input(
        "encoded_request: \"R0VUIC8gSFRUUC8xLjENCkhvc3Q6IGxvY2FsaG9zdA0KU29tZUhlYWRlcjogSGVhZGVyZGF0YQ1JbmplY3RlZEhlYWRlcjogcmVzcG9uc2Vfc3BsaXR0aW5nX2NvZGUNCg0K\"",
    ))
    .expect("builds");
    assert_eq!(
        header(&request, "SomeHeader"),
        Some(b"Headerdata\rInjectedHeader: response_splitting_code".as_slice())
    );
}

#[test]
fn bad_base64_is_refused() {
    for bad in ["not base64!", "QUJD=", "QQ==QQ=="] {
        let err = build(&input(&format!("encoded_request: \"{bad}\""))).expect_err(bad);
        assert!(matches!(err, BuildError::NotBase64), "{bad}: {err}");
    }
}

#[test]
fn the_base64_ignores_line_breaks() {
    let request = build(&input(
        "encoded_request: \"R0VUIC8gSFRUUC8xLjEN\\nCkhvc3Q6IHg=\\n\"",
    ))
    .expect("builds");
    assert_eq!(request.headers, [(b"Host".to_vec(), b"x".to_vec())]);
}

#[test]
fn every_test_of_the_corpus_builds_or_is_a_known_refusal() {
    let mut refused = Vec::new();
    for test in common::corpus().tests() {
        for stage in &test.test.stages {
            if let Err(err) = build(&stage.input) {
                refused.push(format!("{}: {err}", test.id()));
            }
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}
