// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::Ipv4Addr;

use foulwaf_engine::{Connection, Phase};
use serde_json::{Value, json};

use super::*;
use crate::request::Denial;

fn at(seconds: u64, millis: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(seconds, millis * 1_000_000)
}

fn request() -> Request {
    Request {
        application: None,
        id: "abc".to_owned(),
        connection: Connection {
            client_addr: Ipv4Addr::new(192, 0, 2, 1).into(),
        },
        client_port: 4242,
        server: ([198, 51, 100, 7], 443).into(),
        method: b"GET".to_vec(),
        uri: b"/?q=\xff\"".to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"Host".to_vec(), b"example.com".to_vec()),
            (b"Authorization".to_vec(), b"Basic dXNlcjpwYXNz".to_vec()),
        ],
        body: b"a=1".to_vec(),
        body_truncated: None,
    }
}

fn verdict(rule_engine: RuleEngine, rules: Vec<MatchedRule>) -> Evaluation {
    Evaluation {
        verdict: Verdict {
            rule_engine,
            matched_rules: rules,
            ..Verdict::default()
        },
        ..Evaluation::default()
    }
}

fn rule(id: u32, matches: Vec<MatchedValue>) -> MatchedRule {
    MatchedRule {
        id,
        severity: None,
        tags: [].into(),
        msg: Vec::new(),
        msg_is_literal: false,
        log_data: Vec::new(),
        matches,
    }
}

/// The record of `evaluation`, at `level`, under the default redaction, as JSON; `None` when it is not logged.
fn json_at(level: Option<AuditLevel>, request: &Request, evaluation: &Evaluation) -> Option<Value> {
    json_with(
        level,
        &default_redaction(),
        request,
        evaluation,
        &Ok(Summary::of(&evaluation.verdict)),
    )
}

fn json_with(
    level: Option<AuditLevel>,
    redaction: &Redaction,
    request: &Request,
    evaluation: &Evaluation,
    answer: &Result<Summary, Failure>,
) -> Option<Value> {
    let origin = Origin {
        sha256: "h",
        application: "app",
        route: None,
        access: None,
        location: &Location::default(),
        level,
        slow_threshold: None,
        redaction,
    };
    let bytes = record(
        at(0, 0),
        &origin,
        request,
        evaluation,
        answer,
        Duration::ZERO,
    )?;
    // One line: its only newline ends it.
    assert_eq!(
        bytes.iter().position(|byte| *byte == b'\n'),
        Some(bytes.len() - 1)
    );
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn default_redaction() -> Redaction {
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    Redaction::new(
        &names(&crate::config::DEFAULT_AUDIT_REDACT),
        &names(&crate::config::DEFAULT_AUDIT_REDACT_ARGS),
    )
}

#[test]
fn timestamps_are_utc_rfc3339() {
    assert_eq!(Rfc3339(at(0, 0)).to_string(), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        Rfc3339(at(951_782_400, 5)).to_string(),
        "2000-02-29T00:00:00.005Z"
    );
    assert_eq!(
        Rfc3339(at(1_700_000_000, 123)).to_string(),
        "2023-11-14T22:13:20.123Z"
    );
    assert_eq!(
        Rfc3339(at(4_102_444_799, 999)).to_string(),
        "2099-12-31T23:59:59.999Z"
    );
    // 2100 is not a leap year; 2400 is, and its 29 February is the last day of a 400-year era.
    assert_eq!(
        Rfc3339(at(4_107_456_000, 0)).to_string(),
        "2100-02-28T00:00:00.000Z"
    );
    assert_eq!(
        Rfc3339(at(4_107_542_400, 0)).to_string(),
        "2100-03-01T00:00:00.000Z"
    );
    assert_eq!(
        Rfc3339(at(13_574_563_200, 0)).to_string(),
        "2400-02-29T00:00:00.000Z"
    );
    assert_eq!(
        Rfc3339(at(13_574_649_600, 0)).to_string(),
        "2400-03-01T00:00:00.000Z"
    );
}

/// The test vectors of RFC 4648 § 10.
#[test]
fn base64_is_rfc4648() {
    for (bytes, text) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(bytes.as_bytes()), text);
    }
    assert_eq!(base64(&[0xff, 0xfe, 0xfd, 0xfc]), "//79/A==");
}

/// D88: a byte string is a JSON string when it is UTF-8, else an object that keeps every byte.
#[test]
fn bytes_are_a_string_when_utf8_else_base64() {
    let json = |bytes: &[u8]| serde_json::to_value(Bytes(Cow::Borrowed(bytes))).unwrap();
    assert_eq!(json(b"caf\xc3\xa9 \"q\""), json!("café \"q\""));
    assert_eq!(json(b"/?q=\xff\""), json!({"base64": "Lz9xPf8i"}));
}

#[test]
fn the_record_has_the_shape_of_d89() {
    let evaluation = Evaluation {
        verdict: Verdict {
            interruption: Some(Interruption {
                rule_id: 949_110,
                status: 403,
                phase: Phase::RequestBody,
            }),
            matched_rules: vec![MatchedRule {
                id: 942_100,
                severity: Some(Severity::Critical),
                tags: ["attack-sqli".into()].into(),
                msg: b"SQL \"injection\"".to_vec(),
                msg_is_literal: true,
                log_data: b"Matched Data: 1' or '1'='1".to_vec(),
                matches: Vec::new(),
            }],
            blocking_anomaly_score: 5,
            detection_anomaly_score: 5,
            ..Verdict::default()
        },
        request_headers: Duration::from_micros(10),
        request_body: Duration::from_micros(20),
        logging: Duration::from_micros(30),
    };
    let origin = Origin {
        sha256: "deadbeef",
        application: "app",
        route: None,
        access: None,
        location: &Location::default(),
        level: None,
        slow_threshold: None,
        redaction: &Redaction::default(),
    };
    let bytes = record(
        at(1_700_000_000, 1),
        &origin,
        &request(),
        &evaluation,
        &Ok(Summary::of(&evaluation.verdict)),
        Duration::from_micros(7),
    )
    .unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json,
        json!({
            "v": 1,
            "ts": "2023-11-14T22:13:20.001Z",
            "sha256": "deadbeef",
            "id": "abc",
            "application": "app",
            "reasons": ["relevant"],
            "request": {
                "client": {"address": "192.0.2.1", "port": 4242},
                "server": {"address": "198.51.100.7", "port": 443},
                "method": "GET",
                "uri": {"base64": "Lz9xPf8i"},
                "proto": "HTTP/1.1",
                "body_len": 3,
            },
            "verdict": {
                "action": "deny",
                "status": 403,
                "interrupted_by": 949_110,
                "blocking_score": 5,
                "detection_score": 5,
                "rules": [{
                    "id": 942_100,
                    "severity": "CRITICAL",
                    "msg": "SQL \"injection\"",
                    "data": "Matched Data: 1' or '1'='1",
                    "tags": ["attack-sqli"],
                }],
            },
            "queue_us": 7,
            "eval_us": 60,
            "phases_us": {"request_headers": 10, "request_body": 20, "logging": 30},
        })
    );
    // The HTTP check reads the ids of the matched rules as the `id`s that open an object (D109).
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(r#"{"id":942100,"#));
}

/// D79: `relevant` logs a transaction that matched, was or would have been interrupted, or timed out; `all` and
/// `verbose` log every one.
#[test]
fn each_level_logs_what_d79_says() {
    let clean = verdict(RuleEngine::On, Vec::new());
    let matched = verdict(RuleEngine::On, vec![rule(1, Vec::new())]);
    assert_eq!(
        json_at(Some(AuditLevel::Relevant), &request(), &clean),
        None
    );
    assert!(json_at(Some(AuditLevel::Relevant), &request(), &matched).is_some());
    for level in [AuditLevel::All, AuditLevel::Verbose] {
        assert!(json_at(Some(level), &request(), &clean).is_some());
    }
    for relevant in [
        Verdict {
            interruption: Some(Interruption {
                rule_id: 1,
                status: 403,
                phase: Phase::RequestHeaders,
            }),
            ..Verdict::default()
        },
        Verdict {
            would_interrupt: Some(Interruption {
                rule_id: 1,
                status: 403,
                phase: Phase::RequestHeaders,
            }),
            ..Verdict::default()
        },
        Verdict {
            deadline_exceeded: Some(Phase::RequestHeaders),
            ..Verdict::default()
        },
    ] {
        assert!(is_relevant(&relevant));
    }
    assert!(!is_relevant(&Verdict::default()));
}

/// D79: unset, the level is `all` for a transaction that ran under `DetectionOnly` and `relevant` otherwise.
#[test]
fn the_default_level_follows_the_rule_engine() {
    let detection_only = verdict(RuleEngine::DetectionOnly, Vec::new());
    assert!(json_at(None, &request(), &detection_only).is_some());
    assert_eq!(
        json_at(None, &request(), &verdict(RuleEngine::On, Vec::new())),
        None
    );
    assert_eq!(
        json_at(None, &request(), &verdict(RuleEngine::Off, Vec::new())),
        None
    );
    assert_eq!(
        json_at(Some(AuditLevel::Relevant), &request(), &detection_only),
        None
    );
    assert_eq!(
        level_of(Some(AuditLevel::Verbose), &detection_only.verdict),
        AuditLevel::Verbose
    );
}

/// D89: `relevant` and `all` leave out the headers and the matches; `verbose` holds them; no level holds the body.
#[test]
fn verbose_adds_the_headers_and_the_matches() {
    let found = MatchedValue {
        variable: "ARGS",
        key: Some(b"q".to_vec().into()),
        value: b"1' or 1=1".as_slice().into(),
    };
    let evaluation = verdict(RuleEngine::On, vec![rule(942_100, vec![found])]);
    for level in [AuditLevel::Relevant, AuditLevel::All] {
        let json = json_at(Some(level), &request(), &evaluation).unwrap();
        assert_eq!(json["request"].get("headers"), None);
        assert_eq!(json["verdict"]["rules"][0].get("matches"), None);
        assert_eq!(json["request"].get("body"), None);
    }
    let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
    assert_eq!(
        json["request"]["headers"],
        json!([["Host", "example.com"], ["Authorization", "[redacted]"]])
    );
    assert_eq!(
        json["verdict"]["rules"][0]["matches"],
        json!([{"variable": "ARGS:q", "value": "1' or 1=1"}])
    );
    assert_eq!(json["request"].get("body"), None);
    assert_eq!(json["request"]["body_len"], 3);
}

/// A variable with no key is named alone.
#[test]
fn a_match_without_a_key_is_named_by_its_variable() {
    let found = MatchedValue {
        variable: "REQUEST_METHOD",
        key: None,
        value: b"TRACE".as_slice().into(),
    };
    assert_eq!(variable_name(&found).0, b"REQUEST_METHOD".as_slice());
    let empty = MatchedValue {
        key: Some(Vec::new().into()),
        ..found
    };
    assert_eq!(variable_name(&empty).0, b"REQUEST_METHOD:".as_slice());
}

/// D151, D236: redaction decides on the key of each match, so each match at a hidden argument's name has its value
/// hidden, and a key that is not UTF-8 makes the name base64, with no byte lost.
#[test]
fn each_match_at_a_hidden_name_is_hidden_and_a_key_that_is_not_utf8_is_base64() {
    let found = |variable, key: &[u8], value: &[u8]| MatchedValue {
        variable,
        key: Some(key.to_vec().into()),
        value: value.into(),
    };
    let password = found("ARGS", b"password", b"hunter2");
    let binary = found("ARGS_NAMES", b"\xff", b"\xff");
    let matches = vec![password.clone(), password, binary];
    let evaluation = verdict(RuleEngine::On, vec![rule(1, matches)]);
    let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
    assert_eq!(
        json["verdict"]["rules"][0]["matches"],
        json!([
            {"variable": "ARGS:password", "value": "[redacted]"},
            {"variable": "ARGS:password", "value": "[redacted]"},
            {"variable": {"base64": "QVJHU19OQU1FUzr/"}, "value": "[redacted]"},
        ])
    );
}

/// D151, D219: a hidden argument is hidden in the URI, in its matches, and so are the `msg` and `logdata` of the rule
/// that matched it, which copy it.
#[test]
fn a_hidden_argument_is_hidden_everywhere_the_record_shows_it() {
    let found = MatchedValue {
        variable: "ARGS",
        key: Some(b"password".to_vec().into()),
        value: b"hunter2".as_slice().into(),
    };
    let evaluation = verdict(
        RuleEngine::On,
        vec![MatchedRule {
            msg: b"bad value hunter2".to_vec(),
            log_data: b"Matched Data: hunter2 found within ARGS:password: hunter2".to_vec(),
            ..rule(1, vec![found])
        }],
    );
    let request = Request {
        uri: b"/login?user=bob&password=hunter2".to_vec(),
        ..request()
    };
    let json = json_at(Some(AuditLevel::Verbose), &request, &evaluation).unwrap();
    assert_eq!(
        json["request"]["uri"],
        "/login?user=bob&password=[redacted]"
    );
    let rule = &json["verdict"]["rules"][0];
    assert_eq!(rule["msg"], "[redacted]");
    assert_eq!(rule["data"], "[redacted]");
    assert_eq!(
        rule["matches"],
        json!([{"variable": "ARGS:password", "value": "[redacted]"}])
    );
    let text = json.to_string();
    assert!(!text.contains("hunter2"), "{text}");
}

/// D219: a rule that matched a hidden argument keeps a `msg` that is literal text, which holds no request data, and
/// hides one that has a macro; its `data` is hidden whole either way.
#[test]
fn a_literal_msg_of_a_hidden_rule_is_kept() {
    let found = || MatchedValue {
        variable: "ARGS",
        key: Some(b"password".to_vec().into()),
        value: b"hunter2".as_slice().into(),
    };
    let evaluation = verdict(
        RuleEngine::On,
        vec![
            MatchedRule {
                msg: b"SQL Injection Attack".to_vec(),
                msg_is_literal: true,
                log_data: b"Matched Data: hunter2".to_vec(),
                ..rule(1, vec![found()])
            },
            MatchedRule {
                msg: b"found hunter2".to_vec(),
                msg_is_literal: false,
                log_data: b"Matched Data: hunter2".to_vec(),
                ..rule(2, vec![found()])
            },
            // What a reader that ignores the field gets: the text hidden.
            MatchedRule {
                msg: b"found hunter2".to_vec(),
                log_data: b"Matched Data: hunter2".to_vec(),
                ..rule(3, vec![found()])
            },
        ],
    );
    let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
    let rules = &json["verdict"]["rules"];
    assert_eq!(rules[0]["msg"], "SQL Injection Attack");
    assert_eq!(rules[1]["msg"], "[redacted]");
    assert_eq!(rules[2]["msg"], "[redacted]");
    for rule in rules.as_array().unwrap() {
        assert_eq!(rule["data"], "[redacted]");
    }
    assert!(!json.to_string().contains("hunter2"));
}

/// D219: the time to build a record is in proportion to its size, a hidden value of 600 KB and a `data` of 1.2 MB
/// that repeats it included: a search of the value at each byte of the text took seconds for such a record, where a
/// text that holds none takes a millisecond (D205 left that cost).
#[test]
fn a_long_hidden_value_costs_time_in_proportion_to_its_size() {
    let mut text = vec![b'a'; 1_200_000];
    text.extend_from_slice(b"<script>");
    let mut value = vec![b'a'; 600_000];
    value.extend_from_slice(b"<script>x");
    let found = MatchedValue {
        variable: "ARGS",
        key: Some(b"password".to_vec().into()),
        value: value.into(),
    };
    let evaluation = verdict(
        RuleEngine::On,
        vec![MatchedRule {
            msg: b"found".to_vec(),
            log_data: text,
            ..rule(1, vec![found])
        }],
    );
    let started = std::time::Instant::now();
    let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(json["verdict"]["rules"][0]["data"], "[redacted]");
}

/// D219: `msg` and `data` end at 280 bytes, as Coraza's do, and a value of `matches` at 1,024, on a character
/// boundary, so that a text stays a JSON string where it was one; text that fits is written whole.
#[test]
fn msg_data_and_matches_are_cut_where_the_record_writes_them() {
    // `é` takes two bytes: the cut at 280 falls between them for the odd offset.
    let long = |prefix: &str, character: &str, bytes: usize| {
        let mut text = prefix.to_owned();
        while text.len() < bytes {
            text.push_str(character);
        }
        text
    };
    let found = |value: String| MatchedValue {
        variable: "ARGS",
        key: Some(b"q".to_vec().into()),
        value: value.into_bytes().into(),
    };
    let evaluation = verdict(
        RuleEngine::On,
        vec![
            MatchedRule {
                msg: long("", "a", 300).into_bytes(),
                log_data: long("x", "é", 400).into_bytes(),
                ..rule(1, vec![found(long("", "b", 5000))])
            },
            MatchedRule {
                msg: long("", "a", 280).into_bytes(),
                log_data: Vec::new(),
                ..rule(
                    2,
                    vec![found(long("y", "é", 3000)), found(long("", "c", 1024))],
                )
            },
        ],
    );
    let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let (first, second) = (&json["verdict"]["rules"][0], &json["verdict"]["rules"][1]);
    assert_eq!(text(&first["msg"]), long("", "a", 280));
    // 1 + 139 characters of two bytes: the 140th would end at 281.
    assert_eq!(text(&first["data"]), long("x", "é", 279));
    assert_eq!(text(&first["matches"][0]["value"]), long("", "b", 1024));
    assert_eq!(text(&second["msg"]), long("", "a", 280));
    assert_eq!(text(&second["matches"][0]["value"]), long("y", "é", 1023));
    assert_eq!(text(&second["matches"][1]["value"]), long("", "c", 1024));
}

/// D237: the name of a match is cut where `msg` is, `VARIABLE:` included, and what redaction hides is decided on the
/// whole key: a listed part past the cut still hides the value.
#[test]
fn the_name_of_a_match_is_cut_and_its_whole_key_decides_what_is_hidden() {
    let found = |key: Vec<u8>| MatchedValue {
        variable: "ARGS",
        key: Some(key.into()),
        value: b"hunter2".as_slice().into(),
    };
    let recorded = |key: Vec<u8>| {
        let evaluation = verdict(RuleEngine::On, vec![rule(1, vec![found(key)])]);
        let json = json_at(Some(AuditLevel::Verbose), &request(), &evaluation).unwrap();
        json["verdict"]["rules"][0]["matches"][0].clone()
    };
    // `ARGS:` takes 5 of the 280 bytes.
    let fits = "a".repeat(275);
    assert_eq!(
        recorded(fits.clone().into_bytes())["variable"],
        format!("ARGS:{fits}")
    );
    let long = recorded(format!("{fits}b").into_bytes());
    assert_eq!(long["variable"], format!("ARGS:{fits}"));
    assert_eq!(long["value"], "hunter2");
    // 137 characters of two bytes end at 279: the 138th would end at 281.
    assert_eq!(
        recorded("é".repeat(60_000).into_bytes())["variable"],
        format!("ARGS:{}", "é".repeat(137))
    );
    // Bytes that are not UTF-8 are cut at the limit: 280 bytes are 376 characters of base64.
    let raw = recorded(vec![0xff; 60_000]);
    assert_eq!(raw["variable"]["base64"].as_str().unwrap().len(), 376);
    let hidden = recorded(format!("{}password", "a".repeat(60_000)).into_bytes());
    assert_eq!(hidden["variable"], format!("ARGS:{fits}"));
    assert_eq!(hidden["value"], "[redacted]");
}

/// D219: only a character the limit splits is cut back; bytes that are not UTF-8 are cut at the limit, as they are.
#[test]
fn a_cut_leaves_bytes_that_are_not_utf8_as_they_are() {
    let bounded = |bytes: Vec<u8>| Bytes::bounded(Cow::Owned(bytes), 280).0.len();
    // Continuation bytes with no start: a walk back to a character would empty the text.
    assert_eq!(bounded(vec![0x80; 300]), 280);
    assert_eq!(bounded(vec![0xff; 300]), 280);
    // 140 characters of two bytes end at 280.
    assert_eq!(bounded("é".repeat(200).into_bytes()), 280);
    // One byte and 139 characters end at 279: the 140th would end at 281.
    assert_eq!(bounded(format!("a{}", "é".repeat(200)).into_bytes()), 279);
    // A text that fits is kept whole.
    assert_eq!(bounded(vec![0x80; 280]), 280);
    assert_eq!(bounded(vec![b'a'; 3]), 3);
}

/// D151: a header, a cookie or an argument that `audit_redact` and `audit_redact_args` name is hidden whatever the
/// case of its name in the request, at each level that shows it, and no byte of its value is in the line at any level.
#[test]
fn what_the_lists_name_is_hidden_in_any_case_at_each_level() {
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    let redaction = Redaction::new(&names(&["X-Api-Key", "cookie"]), &names(&["Token"]));
    let found = |variable, key: &[u8], value: &[u8]| MatchedValue {
        variable,
        key: Some(key.to_vec().into()),
        value: value.into(),
    };
    let evaluation = verdict(
        RuleEngine::On,
        vec![MatchedRule {
            msg: b"bad api_token=argsecret and ARGSVALUE".to_vec(),
            log_data: b"ARGSVALUE".to_vec(),
            ..rule(
                1,
                vec![
                    found("ARGS", b"ApiToken", b"ARGSVALUE"),
                    found("REQUEST_HEADERS", b"Host", b"example.com"),
                ],
            )
        }],
    );
    let secrets = [
        "keysecret",
        "cookiesecret",
        "uriSecret",
        "argsecret",
        "ARGSVALUE",
    ];
    for (header, cookie) in [
        ("x-api-key", "cookie"),
        ("X-API-KEY", "COOKIE"),
        ("X-Api-Key", "Cookie"),
    ] {
        let request = Request {
            uri: b"/p?ok=1&API_TOKEN=uriSecret&x=2".to_vec(),
            headers: vec![
                (b"Host".to_vec(), b"example.com".to_vec()),
                (header.as_bytes().to_vec(), b"keysecret".to_vec()),
                (
                    cookie.as_bytes().to_vec(),
                    b"theme=dark; sid=cookiesecret".to_vec(),
                ),
            ],
            ..self::request()
        };
        for level in [AuditLevel::Relevant, AuditLevel::All, AuditLevel::Verbose] {
            let json = json_with(
                Some(level),
                &redaction,
                &request,
                &evaluation,
                &Ok(Summary::of(&evaluation.verdict)),
            )
            .unwrap();
            let text = json.to_string();
            for secret in secrets {
                assert!(!text.contains(secret), "{level:?} {header}: {text}");
            }
            assert_eq!(json["request"]["uri"], "/p?ok=1&API_TOKEN=[redacted]&x=2");
            assert_eq!(json["verdict"]["rules"][0]["msg"], "[redacted]");
            if level == AuditLevel::Verbose {
                assert_eq!(
                    json["request"]["headers"],
                    json!([
                        ["Host", "example.com"],
                        [header, "[redacted]"],
                        [cookie, "theme=[redacted]; sid=[redacted]"],
                    ])
                );
                assert_eq!(
                    json["verdict"]["rules"][0]["matches"],
                    json!([
                        {"variable": "ARGS:ApiToken", "value": "[redacted]"},
                        {"variable": "REQUEST_HEADERS:Host", "value": "example.com"},
                    ])
                );
            } else {
                assert_eq!(json["request"].get("headers"), None);
            }
        }
    }
}

/// An empty `audit_redact` and `audit_redact_args` hide nothing.
#[test]
fn an_empty_redaction_hides_nothing() {
    let request = Request {
        uri: b"/?password=x".to_vec(),
        ..request()
    };
    let evaluation = verdict(RuleEngine::On, Vec::new());
    let json = json_with(
        Some(AuditLevel::Verbose),
        &Redaction::default(),
        &request,
        &evaluation,
        &Ok(Summary::default()),
    )
    .unwrap();
    assert_eq!(json["request"]["uri"], "/?password=x");
    assert_eq!(json["request"]["headers"][1][1], "Basic dXNlcjpwYXNz");
}

#[test]
fn detection_only_record_says_what_would_have_happened() {
    let evaluation = Evaluation {
        verdict: Verdict {
            would_interrupt: Some(Interruption {
                rule_id: 949_110,
                status: 403,
                phase: Phase::RequestBody,
            }),
            ..Verdict::default()
        },
        ..Evaluation::default()
    };
    let json = json_at(None, &request(), &evaluation).unwrap();
    assert_eq!(json["verdict"]["action"], "pass");
    assert_eq!(
        json["verdict"]["would_deny"],
        json!({"rule_id": 949_110, "status": 403})
    );
    assert_eq!(json["verdict"].get("status"), None);
}

/// D92: in a transaction `ctl:ruleEngine` moved to `DetectionOnly` (D135) a body refused for its size is only
/// recorded: the record passes and says the 413 of no rule would have denied.
#[test]
fn detection_only_record_holds_a_body_refused_for_its_size() {
    let evaluation = Evaluation {
        verdict: Verdict {
            would_interrupt: Some(Interruption {
                rule_id: 0,
                status: 413,
                phase: Phase::RequestBody,
            }),
            ..Verdict::default()
        },
        ..Evaluation::default()
    };
    let json = json_at(None, &request(), &evaluation).unwrap();
    assert_eq!(json["verdict"]["action"], "pass");
    assert_eq!(
        json["verdict"]["would_deny"],
        json!({"rule_id": 0, "status": 413})
    );
    assert_eq!(json["verdict"].get("status"), None);
    assert_eq!(json["verdict"].get("interrupted_by"), None);
}

/// D92: a body refused for its size is a transaction no rule matched, and it is logged: `interrupted_by` is 0, the
/// rule list is empty, and the size the client sent is in `body_truncated`.
#[test]
fn a_body_refused_for_its_size_is_logged_as_a_413_of_no_rule() {
    let evaluation = Evaluation {
        verdict: Verdict {
            interruption: Some(Interruption {
                rule_id: 0,
                status: 413,
                phase: Phase::RequestBody,
            }),
            ..Verdict::default()
        },
        ..Evaluation::default()
    };
    let request = Request {
        body_truncated: Some(1_000_000),
        ..request()
    };
    let json = json_at(None, &request, &evaluation).unwrap();
    assert_eq!(json["verdict"]["action"], "deny");
    assert_eq!(json["verdict"]["status"], 413);
    assert_eq!(json["verdict"]["interrupted_by"], 0);
    assert_eq!(json["verdict"]["rules"], json!([]));
    assert_eq!(json["request"]["body_truncated"], 1_000_000);
}

/// A timeout is always logged, with the answer `on_timeout` gave as its action (D85).
#[test]
fn a_timeout_record_says_timeout_and_the_answer() {
    let evaluation = Evaluation {
        verdict: Verdict {
            deadline_exceeded: Some(Phase::RequestBody),
            ..Verdict::default()
        },
        ..Evaluation::default()
    };
    let redaction = Redaction::default();
    let json = |answer| json_with(None, &redaction, &request(), &evaluation, answer).unwrap();
    let error = json(&Err(Failure::Timeout));
    assert_eq!(error["verdict"]["action"], "error");
    assert_eq!(error["verdict"]["timeout"], true);
    assert_eq!(error["verdict"].get("status"), None);
    let denied = Summary {
        denial: Some(Denial {
            status: 403,
            rule_id: 0,
        }),
        ..Summary::default()
    };
    let deny = json(&Ok(denied));
    assert_eq!(deny["verdict"]["action"], "deny");
    assert_eq!(deny["verdict"]["status"], 403);
    assert_eq!(deny["verdict"].get("interrupted_by"), None);
    let pass = json_at(Some(AuditLevel::All), &request(), &Evaluation::default()).unwrap();
    assert_eq!(pass["verdict"].get("timeout"), None);
}

/// The record of `evaluation`, which took `took` in each phase, at `level` with `audit_slow_threshold` `threshold`.
fn json_slow(
    level: Option<AuditLevel>,
    threshold: Option<Duration>,
    evaluation: Evaluation,
    took: Duration,
) -> Option<Value> {
    let evaluation = Evaluation {
        request_headers: took,
        request_body: took,
        logging: took,
        ..evaluation
    };
    let origin = Origin {
        sha256: "h",
        application: "app",
        route: None,
        access: None,
        location: &Location::default(),
        level,
        slow_threshold: threshold,
        redaction: &Redaction::default(),
    };
    let answer = Ok(Summary::of(&evaluation.verdict));
    let bytes = record(
        at(0, 0),
        &origin,
        &request(),
        &evaluation,
        &answer,
        Duration::ZERO,
    )?;
    Some(serde_json::from_slice(&bytes).unwrap())
}

/// D152: an evaluation that takes `audit_slow_threshold` or longer is logged at `relevant` though nothing matched,
/// with the reason `slow` and the time of each phase; a quicker one is not.
#[test]
fn a_slow_transaction_is_logged_whatever_its_level() {
    let clean = || verdict(RuleEngine::On, Vec::new());
    let relevant = Some(AuditLevel::Relevant);
    let threshold = Some(Duration::from_micros(30));
    let json = json_slow(relevant, threshold, clean(), Duration::from_micros(10)).unwrap();
    assert_eq!(json["reasons"], json!(["slow"]));
    assert_eq!(json["eval_us"], 30);
    assert_eq!(
        json["phases_us"],
        json!({"request_headers": 10, "request_body": 10, "logging": 10})
    );
    assert_eq!(json["verdict"]["rules"], json!([]));
    assert_eq!(json["request"].get("headers"), None);
    let quick = Duration::from_micros(9);
    assert_eq!(json_slow(relevant, threshold, clean(), quick), None);
    assert_eq!(
        json_slow(relevant, None, clean(), Duration::from_secs(1)),
        None
    );
    let all = json_slow(Some(AuditLevel::All), threshold, clean(), quick).unwrap();
    assert_eq!(all.get("reasons"), None);
    let matched = verdict(RuleEngine::On, vec![rule(1, Vec::new())]);
    let both = json_slow(relevant, threshold, matched, Duration::from_micros(10)).unwrap();
    assert_eq!(both["reasons"], json!(["relevant", "slow"]));
}

/// D152: the threshold counts the engine time of the phases, not the wait in the queue.
#[test]
fn the_slow_threshold_counts_the_evaluation_only() {
    let origin = Origin {
        sha256: "h",
        application: "app",
        route: None,
        access: None,
        location: &Location::default(),
        level: Some(AuditLevel::Relevant),
        slow_threshold: Some(Duration::from_millis(1)),
        redaction: &Redaction::default(),
    };
    let evaluation = verdict(RuleEngine::On, Vec::new());
    let answer = Ok(Summary::default());
    let waited = Duration::from_secs(1);
    assert_eq!(
        record(at(0, 0), &origin, &request(), &evaluation, &answer, waited),
        None
    );
}

/// D239: the line names the route that chose the application, after it; without a route it has no `route` at all.
#[test]
fn a_route_is_named_when_one_chose_the_application() {
    let evaluation = verdict(RuleEngine::On, Vec::new());
    let line = |route| {
        let origin = Origin {
            sha256: "h",
            application: "app",
            route,
            access: None,
            location: &Location::default(),
            level: Some(AuditLevel::All),
            slow_threshold: None,
            redaction: &Redaction::default(),
        };
        let bytes = record(
            at(0, 0),
            &origin,
            &request(),
            &evaluation,
            &Ok(Summary::default()),
            Duration::ZERO,
        )
        .unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let routed = line(Some("api"));
    assert!(
        routed.contains(r#""application":"app","route":"api","#),
        "{routed}"
    );
    let plain = line(None);
    assert!(!plain.contains("route"), "{plain}");
}

/// D219, D248: the organisation is cut as the other texts are, back to the start of a character.
#[test]
fn a_long_organisation_is_cut_and_stays_a_string() {
    let geo = |organisation: &str| {
        let location = Location {
            organisation: Some(organisation.into()),
            ..Location::default()
        };
        serde_json::to_value(GeoPart::of(&location)).unwrap()
    };
    let fits = "a".repeat(280);
    assert_eq!(geo(&fits), json!({"as_org": fits}));
    assert_eq!(geo(&format!("{fits}b")), json!({"as_org": fits}));
    let split = format!("{}é", "a".repeat(279));
    assert_eq!(geo(&split), json!({"as_org": "a".repeat(279)}));
}
