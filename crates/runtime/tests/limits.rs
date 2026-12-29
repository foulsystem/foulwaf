// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The limits of `coraza.conf-recommended` over the embedded CRS, end to end (D92): the argument limit, a truncated
//! body, a size that reaches `SecRequestBodyLimit`, and `ProcessPartial`.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;

use std::time::Duration;

use common::{crs_directives, request, write_config};
use foulwaf_runtime::{ConfigFile, Denial, Request, Runtime, Summary};

const WAIT: Duration = Duration::from_secs(60);

/// `SecArgumentsLimit` and `SecRequestBodyLimit` of `coraza.conf-recommended`.
const ARGUMENTS_LIMIT: usize = 1000;
const BODY_LIMIT: u64 = 13_107_200;

/// A size well past what SPOE sends and under the limit: the client sent 1 MiB.
const SENT: u64 = 1 << 20;

/// `1' OR '1'='1`, which CRS scores 5 at once through libinjection (942100).
const SQLI: &str = "1' OR '1'='1";

const FORM: &str = "application/x-www-form-urlencoded";

fn start(extra: &str) -> Runtime {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    write_config(&path, "", &crs_directives(extra));
    let file = ConfigFile::read(&path).expect("the config is valid");
    Runtime::start(file).expect("the CRS compiles")
}

fn answer(runtime: &Runtime, request: Request) -> Summary {
    runtime
        .submit(request)
        .reply
        .recv_timeout(WAIT)
        .expect("a reply comes")
        .expect("the request is evaluated")
}

/// A POST of `body`; `truncated` is what the integration reports when the body is truncated.
fn post(content_type: &str, body: &[u8], truncated: Option<u64>) -> Request {
    let length = truncated.unwrap_or_else(|| u64::try_from(body.len()).expect("a length"));
    let mut request = request("limits", "/upload");
    request.method = b"POST".to_vec();
    request
        .headers
        .push((b"Content-Type".to_vec(), content_type.as_bytes().to_vec()));
    request
        .headers
        .push((b"Content-Length".to_vec(), length.to_string().into_bytes()));
    request.body = body.to_vec();
    request.body_truncated = truncated;
    request
}

fn denial(status: u16, rule_id: u32) -> Denial {
    Denial { status, rule_id }
}

/// `count` pairs, `k0=1&k1=1` and so on.
fn pairs(count: usize) -> String {
    (0..count)
        .map(|i| format!("k{i}=1"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Rule 200004 (phase 1): one argument past `SecArgumentsLimit` of the query denies with 400, the limit itself does
/// not.
#[test]
fn a_query_past_the_argument_limit_is_denied_by_rule_200004() {
    let runtime = start("");
    let over = request("over", &format!("/search?{}", pairs(ARGUMENTS_LIMIT + 1)));
    assert_eq!(answer(&runtime, over).denial, Some(denial(400, 200_004)));
    let at = request("at", &format!("/search?{}", pairs(ARGUMENTS_LIMIT)));
    assert_eq!(answer(&runtime, at).denial, None);
}

/// Rule 200005 (phase 2): the body's arguments count the same, whether the body is a form or JSON.
#[test]
fn a_body_past_the_argument_limit_is_denied_by_rule_200005() {
    let runtime = start("");
    let form = pairs(ARGUMENTS_LIMIT + 1);
    let json = format!(
        "{{{}}}",
        (0..=ARGUMENTS_LIMIT)
            .map(|i| format!("\"k{i}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    for (content_type, body) in [(FORM, form), ("application/json", json)] {
        let summary = answer(&runtime, post(content_type, body.as_bytes(), None));
        assert_eq!(summary.denial, Some(denial(400, 200_005)), "{content_type}");
    }
    let at = answer(
        &runtime,
        post(FORM, pairs(ARGUMENTS_LIMIT).as_bytes(), None),
    );
    assert_eq!(at.denial, None);
}

/// The text of a body around `value`.
type Body = fn(&str) -> String;

/// D35: a truncated body is read as far as it goes. Rules 200002 and 200003 do not deny what is cut off mid-token or
/// mid-part, and the CRS denies the attack in the part received: the body was parsed, not skipped, for each
/// processor.
#[test]
fn a_truncated_body_is_parsed_and_passes_rules_200002_and_200003() {
    let runtime = start("");
    let json = |value: &str| format!(r#"{{"q":"{value}","b":[2,"#);
    let multipart = |value: &str| {
        format!(
            "--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n{value}\r\n--X\r\n\
Content-Disposition: form-data; name=\"b\"\r\n\r\nwor"
        )
    };
    let xml = |value: &str| format!("<a><b>{value}</b><c>te");
    let bodies: [(&str, Body); 3] = [
        ("application/json", json),
        ("multipart/form-data; boundary=X", multipart),
        ("text/xml", xml),
    ];
    for (content_type, body) in bodies {
        let clean = post(content_type, body("hello").as_bytes(), Some(SENT));
        assert_eq!(answer(&runtime, clean).denial, None, "{content_type}");
        let attack = post(content_type, body(SQLI).as_bytes(), Some(SENT));
        assert_eq!(
            answer(&runtime, attack).denial,
            Some(denial(403, 949_110)),
            "{content_type}"
        );
    }
}

/// D92: the size the integration reports is judged against `SecRequestBodyLimit` as Coraza judges a body
/// (`>=`): 413 of no rule at the limit, a pass one byte under. The 413 has no rule and no score: its size shows in
/// the audit record only (D89).
#[test]
fn a_truncated_body_whose_size_reaches_the_limit_is_denied_with_413() {
    let runtime = start("");
    let body = br#"{"a":1,"b":[2,"#;
    let at = answer(&runtime, post("application/json", body, Some(BODY_LIMIT)));
    assert_eq!(at.denial, Some(denial(413, 0)));
    assert_eq!(at.rule_ids, Vec::<u32>::new());
    assert_eq!(at.anomaly_score, 0);
    let under = answer(
        &runtime,
        post("application/json", body, Some(BODY_LIMIT - 1)),
    );
    assert_eq!(under.denial, None);
}

/// Under `ProcessPartial` the body is read up to the limit: an attack before it is denied, one after it is not. A
/// size past the limit does not refuse it either.
#[test]
fn process_partial_inspects_the_body_up_to_the_limit_only() {
    let runtime = start("SecRequestBodyLimit 200\nSecRequestBodyLimitAction ProcessPartial");
    let padding = "p".repeat(300);
    let before = format!("q={}&pad={padding}", SQLI.replace(' ', "+"));
    let after = format!("pad={padding}&q={}", SQLI.replace(' ', "+"));
    let denied = answer(&runtime, post(FORM, before.as_bytes(), None));
    assert_eq!(denied.denial, Some(denial(403, 949_110)));
    let missed = answer(&runtime, post(FORM, after.as_bytes(), None));
    assert_eq!(missed.denial, None);
    let truncated = answer(&runtime, post(FORM, after.as_bytes(), Some(SENT)));
    assert_eq!(truncated.denial, None);
}

/// D135: under `DetectionOnly` a size that reaches the limit is processed partially, as Coraza v3.9.0 has it: nothing
/// is denied or would be: the line `all` writes under `DetectionOnly` holds no rule and no `would_deny` (D79, D89).
#[test]
fn under_detection_only_a_truncated_body_whose_size_reaches_the_limit_is_not_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    let audit = dir.path().join("audit.jsonl");
    write_config(
        &path,
        &format!("audit_log: {}\n", audit.display()),
        &crs_directives("SecRuleEngine DetectionOnly"),
    );
    let file = ConfigFile::read(&path).expect("the config is valid");
    let runtime = Runtime::start(file).expect("the CRS compiles");
    let body = br#"{"a":1,"b":[2,"#;
    let at = answer(&runtime, post("application/json", body, Some(BODY_LIMIT)));
    assert_eq!(at.denial, None);
    assert_eq!(at.rule_ids, Vec::<u32>::new());
    assert_eq!(at.anomaly_score, 0);
    // Dropping the runtime drains and flushes the audit channel.
    drop(runtime);

    let text = std::fs::read_to_string(&audit).expect("the audit log is opened");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    let verdict = &lines[0]["verdict"];
    assert_eq!(verdict["action"], "pass", "{text}");
    assert_eq!(verdict.get("would_deny"), None, "{text}");
    assert_eq!(verdict["rules"], serde_json::json!([]), "{text}");
    assert_eq!(lines[0]["request"]["body_truncated"], BODY_LIMIT, "{text}");
}
