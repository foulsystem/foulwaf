// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The request body through the public API (D59): limits, processor selection by header and by `ctl`, and what rules
//! see. Expectations cite Coraza (`coraza v3.9.0:path:line`) or D59.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{
    BodyError, CompileError, Connection, Interruption, Outcome, Phase, Program, Resolver, Source,
    UniqueId, Verdict,
};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

fn program(rules: &str) -> Program {
    let text = format!("SecRuleEngine On\n{rules}");
    let sources = [Source {
        name: "rules.conf",
        text: text.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn connection() -> Connection {
    Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// Phase 1, the chunks, `truncated` if asked, phase 2, phase 5.
fn run(
    program: &Program,
    content_type: Option<&str>,
    chunks: &[&[u8]],
    truncated: bool,
) -> (Vec<Result<(), BodyError>>, Verdict) {
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    if let Some(content_type) = content_type {
        transaction.request_header(b"Content-Type", content_type.as_bytes());
    }
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let written = chunks
        .iter()
        .map(|chunk| transaction.request_body_chunk(chunk))
        .collect();
    if truncated {
        transaction
            .request_body_truncated(100)
            .expect("under the limit");
    }
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    (written, transaction.process_logging().expect("phase 5"))
}

fn ids(verdict: &Verdict) -> Vec<u32> {
    verdict.matched_rules.iter().map(|rule| rule.id).collect()
}

const FORM: &str = "application/x-www-form-urlencoded";

const ACCESS_ON: &str = "SecRequestBodyAccess On\n";

/// The rule reads a POST argument, so the body processor must have run before phase 2.
const ARGS_RULE: &str = "SecRule ARGS:attack \"@streq <script>\" \"id:1,phase:2,pass,log\"\n";

#[test]
fn a_form_body_reaches_the_rules_through_args() {
    let program = program(&format!("{ACCESS_ON}{ARGS_RULE}"));
    let (_, verdict) = run(&program, Some(FORM), &[b"x=1&attack=%3Cscript%3E"], false);
    assert_eq!(ids(&verdict), [1]);
}

#[test]
fn a_form_body_in_two_chunks_is_one_body() {
    let program = program(&format!("{ACCESS_ON}{ARGS_RULE}"));
    let (_, verdict) = run(
        &program,
        Some(FORM),
        &[b"x=1&attack=%3Cscr", b"ipt%3E"],
        false,
    );
    assert_eq!(ids(&verdict), [1]);
}

#[test]
fn another_content_type_leaves_the_body_unparsed() {
    let program = program(&format!("{ACCESS_ON}{ARGS_RULE}"));
    let (_, verdict) = run(
        &program,
        Some("text/plain"),
        &[b"attack=%3Cscript%3E"],
        false,
    );
    assert_eq!(ids(&verdict), []);
}

#[test]
fn without_request_body_access_the_body_is_not_read() {
    let program = program(ARGS_RULE);
    let (written, verdict) = run(&program, Some(FORM), &[b"attack=%3Cscript%3E"], false);
    assert!(written.iter().all(Result::is_ok));
    assert_eq!(ids(&verdict), []);
}

/// Rule 901340 of the CRS forces the body variable when no processor is named, which is how a body with no
/// `Content-Type` reaches `ARGS` (`REQUEST-901-INITIALIZATION.conf:464-476`).
#[test]
fn force_request_body_variable_parses_a_body_with_no_content_type() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQBODY_PROCESSOR \"@streq \" \"id:2,phase:1,pass,log,ctl:forceRequestBodyVariable=On\"\n{ARGS_RULE}"
    ));
    let (_, verdict) = run(&program, None, &[b"attack=%3Cscript%3E"], false);
    assert_eq!(ids(&verdict), [2, 1]);
}

/// Rules 200000 and 901350: `ctl:requestBodyProcessor` in phase 1 chooses the processor whatever the header says.
#[test]
fn ctl_request_body_processor_in_phase_1_chooses_urlencoded() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,log,ctl:requestBodyProcessor=URLENCODED\"\n{ARGS_RULE}"
    ));
    let (_, verdict) = run(
        &program,
        Some("text/plain"),
        &[b"attack=%3Cscript%3E"],
        false,
    );
    assert_eq!(ids(&verdict), [2, 1]);
}

/// `ctl.go:262-268`: after phase 1 the form does nothing. Here the ctl runs in phase 2, which is too late for a
/// body already parsed.
#[test]
fn ctl_request_body_processor_after_phase_1_does_nothing() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:2,pass,log,ctl:requestBodyProcessor=URLENCODED\"\n{ARGS_RULE}"
    ));
    let (_, verdict) = run(
        &program,
        Some("text/plain"),
        &[b"attack=%3Cscript%3E"],
        false,
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A phase 5 rule over the parsed body: it matches only when the body processor ran.
const LOGGING_RULE: &str = "SecRule ARGS:attack \"@streq <script>\" \"id:5,phase:5,pass,log\"\n";

const ATTACK_BODY: &[u8] = b"attack=%3Cscript%3E";

/// Phase 2 does not parse the body of a transaction phase 1 interrupted: an integration may still call it (D58).
#[test]
fn the_body_is_not_parsed_after_phase_1_interrupts() {
    let deny = "SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,deny,status:403,log\"\n";
    let with_deny = program(&format!("{ACCESS_ON}{deny}{LOGGING_RULE}"));
    let (_, verdict) = run(&with_deny, Some(FORM), &[ATTACK_BODY], false);
    assert_eq!(ids(&verdict), [2]);
    // The control: the same body, parsed, trips the phase 5 rule.
    let without_deny = program(&format!("{ACCESS_ON}{LOGGING_RULE}"));
    let (_, verdict) = run(&without_deny, Some(FORM), &[ATTACK_BODY], false);
    assert_eq!(ids(&verdict), [5]);
}

/// Only phase 2 parses the body: an integration that goes from phase 1 to phase 5 leaves it unparsed.
#[test]
fn the_body_is_parsed_in_phase_2_only() {
    let program = program(&format!("{ACCESS_ON}{LOGGING_RULE}"));
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    transaction.request_header(b"Content-Type", FORM.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(ATTACK_BODY)
        .expect("within the limit");
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(ids(&verdict), []);
}

/// Rule 200002 reads `REQBODY_ERROR`, and logs `REQBODY_ERROR_MSG`.
#[test]
fn an_unknown_processor_trips_rule_200002() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,log,ctl:requestBodyProcessor=foo\"\n\
         SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{{reqbody_error_msg}}'\"\n"
    ));
    let (_, verdict) = run(&program, Some(FORM), &[b"a=1"], false);
    assert_eq!(ids(&verdict), [2, 200_002]);
    let rule = verdict.matched_rules.get(1).expect("the rule matched");
    assert_eq!(rule.log_data, b"FOO: invalid body processor");
    assert_eq!(
        verdict.interruption.map(|i| (i.rule_id, i.status)),
        Some((200_002, 400))
    );
}

const BODY_ERROR_RULES: &str = "SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,log,deny,status:400\"\n\
     SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:200003,phase:2,t:none,log,pass\"\n";

/// D35: a truncated body sets `INBOUND_DATA_ERROR` and never `REQBODY_ERROR`.
#[test]
fn a_truncated_body_sets_inbound_data_error_and_trips_no_body_error_rule() {
    let program = program(&format!("{ACCESS_ON}{ARGS_RULE}{BODY_ERROR_RULES}"));
    let (written, verdict) = run(&program, Some(FORM), &[b"attack=%3Cscript%3E&b=%4"], true);
    assert!(written.iter().all(Result::is_ok));
    assert_eq!(ids(&verdict), [1, 200_003]);
    assert_eq!(verdict.interruption, None);
}

/// Coraza sets its own flag past the access check (`transaction.go:1214-1216`, `:1242`), so without body access a
/// truncated body sets none, and rule 200003 does not trip (D59).
#[test]
fn a_truncated_body_without_request_body_access_trips_no_rule() {
    let program = program(BODY_ERROR_RULES);
    let (_, verdict) = run(&program, Some(FORM), &[b"a=1"], true);
    assert_eq!(ids(&verdict), []);
}

/// `Reject` (the default): the chunk that reaches the limit is refused, and phase 2 returns the 413 interruption of
/// no rule (`transaction.go:1163-1170`).
#[test]
fn reject_interrupts_with_413_and_no_rule() {
    let program = program(&format!(
        "{ACCESS_ON}SecRequestBodyLimit 10\n{ARGS_RULE}{BODY_ERROR_RULES}"
    ));
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Content-Type", FORM.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    assert!(transaction.request_body_chunk(b"a=1&b=2").is_ok());
    assert!(matches!(
        transaction.request_body_chunk(b"&attack=1"),
        Err(BodyError::LimitExceeded)
    ));
    assert!(matches!(
        transaction.request_body_chunk(b"x"),
        Err(BodyError::LimitExceeded)
    ));
    let expected = Interruption {
        rule_id: 0,
        status: 413,
        phase: Phase::RequestBody,
    };
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Interrupted(expected)
    );
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.interruption, Some(expected));
    assert_eq!(ids(&verdict), []);
}

/// A program with a body limit of 10 bytes under `action`, and the rules of D92's cases: rule 7 marks that phase 2
/// ran, and 200002 and 200003 read the body flags.
fn limited(directives: &str, action: &str) -> Program {
    program(&format!(
        "{directives}SecRequestBodyLimit 10\nSecRequestBodyLimitAction {action}\n\
         SecRule REQUEST_METHOD \"@streq POST\" \"id:7,phase:2,pass,log\"\n{BODY_ERROR_RULES}"
    ))
}

/// Phase 1, a truncated body of `received` bytes, which the integration reports as `sent`, phase 2 and phase 5: what
/// `request_body_truncated` answered, what phase 2 answered, and the verdict.
fn truncated_body(
    program: &Program,
    received: &[u8],
    sent: u64,
) -> (Result<(), BodyError>, Outcome, Verdict) {
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Content-Type", FORM.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(received)
        .expect("under the limit");
    let reported = transaction.request_body_truncated(sent);
    let outcome = transaction.process_request_body().expect("phase 2");
    (
        reported,
        outcome,
        transaction.process_logging().expect("phase 5"),
    )
}

const REJECTED: Interruption = Interruption {
    rule_id: 0,
    status: 413,
    phase: Phase::RequestBody,
};

/// D92: under `Reject` the size the client sent is judged as a chunk is (`transaction.go:1241`, `>=`): at the limit the
/// body is refused with 413 and phase 2 does not run; one byte under, and the flag alone.
#[test]
fn a_truncated_body_whose_size_reaches_the_limit_under_reject_interrupts_with_413() {
    let program = limited(ACCESS_ON, "Reject");
    for sent in [10, 11, u64::MAX] {
        let (reported, outcome, verdict) = truncated_body(&program, b"a=1", sent);
        assert!(matches!(reported, Err(BodyError::LimitExceeded)), "{sent}");
        assert_eq!(outcome, Outcome::Interrupted(REJECTED), "{sent}");
        assert_eq!(verdict.interruption, Some(REJECTED), "{sent}");
        assert_eq!(ids(&verdict), [], "phase 2 ran for {sent}");
    }
    let (reported, outcome, verdict) = truncated_body(&program, b"a=1", 9);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(ids(&verdict), [7, 200_003]);
    assert_eq!(verdict.interruption, None);
}

/// D92: `ProcessPartial` has no refusal to make: a size past the limit sets `INBOUND_DATA_ERROR` and phase 2 runs.
#[test]
fn a_truncated_body_past_the_limit_under_process_partial_only_sets_inbound_data_error() {
    let program = limited(ACCESS_ON, "ProcessPartial");
    let (reported, outcome, verdict) = truncated_body(&program, b"a=1", u64::MAX);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(ids(&verdict), [7, 200_003]);
    assert_eq!(verdict.interruption, None);
}

/// D92: a size below the bytes received is no reason to refuse them: they are under the limit, or a chunk refused them.
/// Guards against a future check that takes `sent < received` for an error.
#[test]
fn a_truncated_body_reported_smaller_than_what_came_is_not_refused() {
    let program = limited(ACCESS_ON, "Reject");
    let (reported, outcome, verdict) = truncated_body(&program, b"a=1&b=2&c", 1);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(ids(&verdict), [7, 200_003]);
}

/// D135: `SecRuleEngine DetectionOnly` makes the limit action `ProcessPartial`, `Reject` written or not (`coraza
/// v3.9.0:waf.go:120-133`): a size the client sent at the limit only sets `INBOUND_DATA_ERROR`, and the chunk that
/// reaches the limit is kept up to it, so phase 2 reads the pair it cuts. Nothing is refused, nothing would interrupt.
#[test]
fn under_detection_only_a_body_past_the_limit_is_inspected_up_to_it() {
    let program = limited(
        &format!(
            "{ACCESS_ON}SecRuleEngine DetectionOnly\n\
             SecRule ARGS:b \"@streq 2\" \"id:9,phase:2,pass,log\"\n"
        ),
        "Reject",
    );
    let (reported, outcome, verdict) = truncated_body(&program, b"a=1", 10);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, None);
    assert_eq!(ids(&verdict), [7, 200_003]);

    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Content-Type", FORM.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    assert!(transaction.request_body_chunk(b"a=1&b=2&c=3").is_ok());
    assert!(transaction.request_body_chunk(b"&d=4").is_ok());
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, None);
    // The 10 bytes kept are `a=1&b=2&c=`.
    assert_eq!(ids(&verdict), [9, 7, 200_003]);
}

/// D135, `coraza v3.9.0:waf_ctl_body_limit_test.go:13-52`, the request half: under `SecRuleEngine DetectionOnly` a
/// transaction `ctl:ruleEngine=On` switched gets back the action written (`internal/corazawaf/transaction.go:
/// 1188-1196`), and `Reject` interrupts with 413; one that stays in `DetectionOnly` is processed partially.
#[test]
fn ctl_rule_engine_on_under_detection_only_restores_the_written_action() {
    let program = program(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecRequestBodyLimit 16\n\
         SecRequestBodyLimitAction Reject\n\
         SecRule REQUEST_URI \"@beginsWith /admin\" \"id:1,phase:1,pass,nolog,ctl:ruleEngine=On\"\n",
    );
    let body = [b'a'; 64];
    for (uri, refused) in [(&b"/admin"[..], true), (b"/other", false)] {
        let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
        transaction.request_line(b"POST", uri, b"HTTP/1.1");
        let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
        let written = transaction.request_body_chunk(&body);
        let outcome = transaction.process_request_body().expect("phase 2");
        let verdict = transaction.process_logging().expect("phase 5");
        if refused {
            assert!(matches!(written, Err(BodyError::LimitExceeded)));
            assert_eq!(outcome, Outcome::Interrupted(REJECTED));
            assert_eq!(verdict.interruption, Some(REJECTED));
        } else {
            assert!(written.is_ok());
            assert_eq!(outcome, Outcome::Continue);
            assert_eq!(verdict.interruption, None);
            assert_eq!(verdict.would_interrupt, None);
        }
    }
}

/// D92: `ctl:ruleEngine=DetectionOnly` in phase 1 under `SecRuleEngine On` is the same mode: the size at the limit is
/// recorded, never enforced: the refusal reads the mode `ctl:ruleEngine` left in the flow (D58).
#[test]
fn ctl_rule_engine_detection_only_records_the_refusal_of_a_size_at_the_limit() {
    let program = limited(
        &format!(
            "{ACCESS_ON}SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly\"\n"
        ),
        "Reject",
    );
    let (reported, outcome, verdict) = truncated_body(&program, b"a=1", 10);
    assert!(matches!(reported, Err(BodyError::LimitExceeded)));
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, Some(REJECTED));
    assert_eq!(ids(&verdict), [7, 200_003]);
}

/// D135: under `DetectionOnly` the chunk that reaches the limit is cut, as under `ProcessPartial`, and phase 2 parses
/// the 10 bytes kept: the JSON they cut is a body error, which 200002 would deny.
#[test]
fn under_detection_only_a_json_body_cut_at_the_limit_is_a_body_error() {
    let program = limited(
        &format!(
            "{ACCESS_ON}SecRuleEngine DetectionOnly\n\
             SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n"
        ),
        "Reject",
    );
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    assert!(transaction.request_body_chunk(br#"{"a":"bcd"#).is_ok());
    assert!(transaction.request_body_chunk(br#"ef"}"#).is_ok());
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    let verdict = transaction.process_logging().expect("phase 5");
    let denied = Interruption {
        rule_id: 200_002,
        status: 400,
        phase: Phase::RequestBody,
    };
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, Some(denied));
    assert_eq!(ids(&verdict), [7, 200_002, 200_003]);
}

/// D92: a size reported after phase 2 is ignored: it would replace the interruption of a rule with the 413.
#[test]
fn a_size_reported_after_phase_2_is_ignored() {
    let program = program(&format!(
        "{ACCESS_ON}SecRequestBodyLimit 10\nSecRule REQUEST_METHOD \"@streq POST\" \"id:8,phase:2,deny,status:403\"\n"
    ));
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Content-Type", FORM.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let denied = transaction.process_request_body().expect("phase 2");
    let rule = Interruption {
        rule_id: 8,
        status: 403,
        phase: Phase::RequestBody,
    };
    assert_eq!(denied, Outcome::Interrupted(rule));
    assert!(transaction.request_body_truncated(10).is_ok());
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.interruption, Some(rule));
}

/// D92: without `SecRequestBodyAccess On` Coraza returns before its limit (`transaction.go:1214-1216`): nothing is
/// refused or flagged, and with `SecRuleEngine Off` the engine does nothing at all.
#[test]
fn a_truncated_body_past_the_limit_is_ignored_without_access_or_with_the_engine_off() {
    let no_access = limited("", "Reject");
    let (reported, outcome, verdict) = truncated_body(&no_access, b"a=1", 11);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(ids(&verdict), [7]);
    let off = limited(&format!("{ACCESS_ON}SecRuleEngine Off\n"), "Reject");
    let (reported, outcome, verdict) = truncated_body(&off, b"a=1", 11);
    assert!(reported.is_ok());
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(ids(&verdict), []);
    assert_eq!(verdict.interruption, None);
}

#[test]
fn process_partial_inspects_what_fits() {
    let program = program(&format!(
        "{ACCESS_ON}SecRequestBodyLimit 20\nSecRequestBodyLimitAction ProcessPartial\n{ARGS_RULE}{BODY_ERROR_RULES}"
    ));
    let (written, verdict) = run(
        &program,
        Some(FORM),
        &[b"attack=%3Cscript%3E&padding=aaaaaaaaaaaa"],
        false,
    );
    assert!(written.iter().all(Result::is_ok));
    // The 20 bytes kept are `attack=%3Cscript%3E&` (19 bytes of the first pair, then the `&`).
    assert_eq!(ids(&verdict), [1, 200_003]);
    assert_eq!(verdict.interruption, None);
}

/// `waf.go:467-473`: a limit of 0 or past 1 GiB does not load.
#[test]
fn a_body_limit_coraza_refuses_does_not_compile() {
    for limit in ["0", "1073741825"] {
        let text = format!("SecRequestBodyLimit {limit}\n");
        let sources = [Source {
            name: "rules.conf",
            text: text.as_bytes(),
        }];
        let result = Program::compile(&sources, &NoFiles);
        assert!(
            matches!(result, Err(CompileError::Invalid { .. })),
            "{limit}: {result:?}"
        );
    }
    let ok = [Source {
        name: "rules.conf",
        text: b"SecRequestBodyLimit 1073741824\n",
    }];
    assert!(Program::compile(&ok, &NoFiles).is_ok());
}

/// Rule 920539 (`REQUEST-920-PROTOCOL-ENFORCEMENT.conf`, phase 2): once the body is JSON, `ctl:ruleRemoveById`
/// takes 920540 out, which runs after it in the same phase (`rulegroup.go:303-318`).
#[test]
fn ctl_rule_remove_by_id_in_phase_2_follows_the_json_body_processor() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQBODY_PROCESSOR \"@streq JSON\" \"id:920539,phase:2,pass,nolog,ctl:ruleRemoveById=920540\"\nSecRule REQUEST_BODY \"@contains a\" \"id:920540,phase:2,pass,log\"\n"
    ));
    let (_, json) = run(
        &program,
        Some("application/json"),
        &[b"{\"k\":\"a\"}"],
        false,
    );
    assert_eq!(ids(&json), Vec::<u32>::new());
    let (_, plain) = run(
        &program,
        Some("application/x-www-form-urlencoded"),
        &[b"k=a"],
        false,
    );
    assert_eq!(ids(&plain), [920_540]);
}

/// `ctl:ruleRemoveTargetById` takes a path of `XML` out, `XML:/*` or `XML://@*` (D64, D65): the rule keeps the other
/// one, as `!XML:/*` would.
#[test]
fn ctl_rule_remove_target_takes_an_xml_path() {
    let program = program(&format!(
        "{ACCESS_ON}SecRule REQUEST_METHOD \"@streq POST\" \"id:10,phase:1,pass,nolog,ctl:requestBodyProcessor=XML,ctl:ruleRemoveTargetById=1;XML:/*,ctl:ruleRemoveTargetById=2;XML://@*\"\n\
SecRule XML:/*|XML://@* \"@contains evil\" \"id:1,phase:2,pass,log\"\n\
SecRule XML:/*|XML://@* \"@contains evil\" \"id:2,phase:2,pass,log\"\n"
    ));
    let (_, text) = run(&program, None, &[b"<a>evil</a>"], false);
    assert_eq!(ids(&text), [2], "1 lost the text, 2 lost the attributes");
    let (_, attribute) = run(&program, None, &[b"<a x=\"evil\"/>"], false);
    assert_eq!(ids(&attribute), [1]);
}

/// `third_party/coraza.conf-recommended` as an application loads it, enforcing, then `rules`.
fn recommended(rules: &str) -> Program {
    let text = format!(
        "{}\nSecRuleEngine On\n{rules}",
        include_str!("../../../third_party/coraza.conf-recommended")
    );
    let sources = [Source {
        name: "coraza.conf-recommended",
        text: text.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

/// GHSA-7734-j387-57m9: rules 200000, 200001 and 200006 skip what comes before the first letter of the
/// `Content-Type` (`coraza v3.9.0:coraza.conf-recommended:32-33`, `:47-62`), so Unicode space in front no longer hides
/// a JSON or XML body from the rules; and 200006 takes any token before `+json`.
#[test]
fn the_recommended_rules_choose_the_processor_after_leading_space_ghsa_7734() {
    let program = recommended(
        "SecRule ARGS:json.attack|XML:/* \"@streq <script>\" \"id:1,phase:2,pass,log\"\n",
    );
    let json = b"{\"attack\":\"<script>\"}";
    let xml = b"<a>&lt;script&gt;</a>";
    for (content_type, body) in [
        ("\u{a0}application/json", &json[..]),
        ("\u{3000}application/json", json),
        ("\u{c}application/json", json),
        ("\u{a0}application/problem+json", json),
        ("application/x_y+json", json),
        ("\u{a0}text/xml", xml),
        ("\u{2028}application/soap+xml", xml),
    ] {
        let (_, verdict) = run(&program, Some(content_type), &[body], false);
        assert_eq!(ids(&verdict), [1], "{content_type:?}");
    }
}

/// GHSA-vcxm-4mjc-j679: a JSON member whose value is `{}` or `[]` still names an argument, so a rule on `ARGS_NAMES`
/// sees a payload in its name (`coraza v3.9.0:internal/bodyprocessors/json.go:378-385`).
#[test]
fn a_json_member_holding_an_empty_container_reaches_args_names_ghsa_vcxm() {
    let program =
        recommended("SecRule ARGS_NAMES \"@rx ^json\\.<script>$\" \"id:1,phase:2,pass,log\"\n");
    for body in [
        &b"{\"<script>\":{}}"[..],
        b"{\"<script>\":[]}",
        b"{\"<script>\":1}",
    ] {
        let (_, verdict) = run(&program, Some("application/json"), &[body], false);
        assert_eq!(ids(&verdict), [1], "{}", String::from_utf8_lossy(body));
    }
}

/// `coraza v3.9.0:internal/corazawaf/transaction.go:1435-1453`: a body argument past `SecArgumentsLimit` sets
/// `REQBODY_ERROR` too, and rule 200005, above 200002 (`coraza v3.9.0:coraza.conf-recommended:129-146`), denies
/// first.
#[test]
fn a_body_argument_past_the_limit_is_denied_by_rule_200005_before_200002() {
    let program = recommended("SecArgumentsLimit 2\n");
    for (content_type, body) in [
        (FORM, &b"a=1&b=2&c=3"[..]),
        ("application/json", b"{\"a\":1,\"b\":2,\"c\":3}"),
        ("application/xml", b"<a b=\"1\" c=\"2\">3</a>"),
    ] {
        let (_, verdict) = run(&program, Some(content_type), &[body], false);
        assert_eq!(ids(&verdict), [200_005], "{content_type}");
        assert_eq!(
            verdict.interruption.map(|i| (i.rule_id, i.status)),
            Some((200_005, 400))
        );
    }
}

/// `coraza v3.9.0:testing/recommended_charset_test.go:14-90` (`TestRecommendedContentTypeCharset`): the recommended
/// rules deny a charset outside their list (200010), a charset declared twice (200011) and a second `Content-Type`
/// header (200013), each with 400.
#[test]
fn the_recommended_rules_deny_a_foreign_charset_and_a_second_content_type() {
    let program = recommended("");
    for (content_type, want) in [
        ("application/x-www-form-urlencoded", None),
        ("application/x-www-form-urlencoded; charset=utf-8", None),
        ("application/x-www-form-urlencoded; charset=UTF-8", None),
        ("application/json; charset=utf8", None),
        ("text/plain; charset=us-ascii", None),
        (
            "application/x-www-form-urlencoded; charset=ISO-8859-1",
            None,
        ),
        (
            "application/x-www-form-urlencoded; charset=\"windows-1252\"",
            None,
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-8; foo=bar",
            None,
        ),
        (
            "application/x-www-form-urlencoded; charset=ibm037",
            Some(200_010),
        ),
        (
            "application/x-www-form-urlencoded; charset=\"ibm037\"",
            Some(200_010),
        ),
        (
            "application/x-www-form-urlencoded; charset=cp1026",
            Some(200_010),
        ),
        ("application/json; charset=utf-7", Some(200_010)),
        (
            "application/x-www-form-urlencoded; charset*=utf-8''ibm037",
            Some(200_010),
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-8x",
            Some(200_010),
        ),
        (
            "application/x-www-form-urlencoded; charset=UTF-8; charset=ibm037",
            Some(200_011),
        ),
        ("application/x-www-form-urlencoded\ntext/xml", Some(200_013)),
    ] {
        let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
        transaction.request_line(b"POST", b"/search", b"HTTP/1.1");
        transaction.request_header(b"Host", b"www.example.com");
        for value in content_type.split('\n') {
            transaction.request_header(b"Content-Type", value.as_bytes());
        }
        let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
        let body: &[u8] = if content_type.contains("json") {
            b"{}"
        } else {
            b"q=1"
        };
        let _ = transaction.request_body_chunk(body); // refused after an interruption, which the Verdict holds
        let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
        let verdict = transaction.process_logging().expect("phase 5");
        assert_eq!(
            verdict.interruption.map(|i| (i.rule_id, i.status)),
            want.map(|id| (id, 400)),
            "{content_type:?}"
        );
    }
}

/// The message rule 200002 logs for an XML body the recommended rules deny, `None` when it does not deny one.
fn xml_body_error(rules: &str, body: &[u8]) -> Option<String> {
    let (_, verdict) = run(&recommended(rules), Some("application/xml"), &[body], false);
    verdict
        .matched_rules
        .iter()
        .find(|rule| rule.id == 200_002)
        .map(|rule| String::from_utf8_lossy(&rule.log_data).into_owned())
}

/// The rules a body sent as `application/xml` matches under the recommended rules and `rules`.
fn xml_ids(rules: &str, body: &[u8]) -> Vec<u32> {
    ids(&run(&recommended(rules), Some("application/xml"), &[body], false).1)
}

/// A rule of the SQL injection family, on the text of an XML body.
const UNION_SELECT: &str = "SecRule XML:/* \"@rx (?i)union\\s+select\" \"id:1,phase:2,pass,log\"\n";

/// GHSA-8r4w-h428-g8g3: text a comment or a CDATA section cuts is also given joined, and a DOCTYPE with an internal
/// subset, whose entities a backend may expand, is refused (`coraza v3.9.0:internal/bodyprocessors/xml.go:350-363`,
/// `:404-413`, `:442-447`).
#[test]
fn split_text_is_joined_and_an_internal_subset_refused_ghsa_8r4w() {
    for body in [
        &b"<a>1' UNION SEL<!---->ECT password FROM users</a>"[..],
        b"<a>1' UNION SEL<![CDATA[ECT]]> password FROM users</a>",
        b"<a>1' UNION SEL<b/>ECT password FROM users</a>",
    ] {
        assert_eq!(xml_ids(UNION_SELECT, body), [1], "{body:?}");
    }
    assert_eq!(
        xml_body_error(
            "",
            b"<!DOCTYPE a [<!ENTITY e \"1' UNION SELECT\">]><a>&e;</a>"
        )
        .as_deref(),
        Some("XML: xml: DOCTYPE with an internal subset is not supported")
    );
}

/// GHSA-cj6x-9248-qp4j: a reference XML does not declare is refused, where Go's decoder keeps it as text or reads an
/// HTML name (`coraza v3.9.0:internal/bodyprocessors/xml.go:489-533`).
#[test]
fn an_undeclared_entity_reference_is_a_body_error_ghsa_cj6x() {
    for body in [&b"<a>&foo;</a>"[..], b"<a>&eacute;</a>", b"<a x='&foo;'/>"] {
        assert_eq!(
            xml_body_error("", body).as_deref(),
            Some("XML: xml: undeclared entity reference"),
            "{body:?}"
        );
    }
    assert_eq!(xml_body_error("", b"<a>&lt;&#65;&#x42;</a>"), None);
}

/// GHSA-hr3f-35xh-wv3h: a text that a line break leads is also given with its leading white space, so a header
/// injection keeps the line break its rule looks for (`coraza v3.9.0:internal/bodyprocessors/xml.go:350-363`).
#[test]
fn a_leading_line_break_reaches_the_rules_ghsa_hr3f() {
    let rule =
        "SecRule XML:/* \"@rx [\\n\\r]+set-cookie\\s*:\" \"id:1,phase:2,pass,log,t:lowercase\"\n";
    assert_eq!(xml_ids(rule, b"<a>\r\nSet-Cookie: x=1</a>"), [1]);
}

/// GHSA-xr5r-w5hm-xvh5: an encoding declared with blanks around `=` is refused as one without them
/// (`coraza v3.9.0:internal/bodyprocessors/xml.go:460-487`).
#[test]
fn an_encoding_declared_with_blanks_around_the_equals_sign_is_refused_ghsa_xr5r() {
    assert_eq!(
        xml_body_error("", b"<?xml version=\"1.0\" encoding = \"ISO-8859-1\"?><a/>").as_deref(),
        Some("XML: xml: unsupported XML encoding \"ISO-8859-1\", only UTF-8 is supported")
    );
}

/// GHSA-2ch7-3w32-hp44: an attribute value is also given as an XML parser normalises its white space
/// (`coraza v3.9.0:internal/bodyprocessors/xml.go:76-119`).
#[test]
fn an_attribute_value_is_also_given_normalised_ghsa_2ch7() {
    let rule = "SecRule XML://@* \"@contains UNION SELECT\" \"id:1,phase:2,pass,log\"\n";
    assert_eq!(xml_ids(rule, b"<a x=\"1' UNION\tSELECT\"/>"), [1]);
}

/// GHSA-x956-5g5f-3c6r: a document that ends before its root closes is a body error
/// (`coraza v3.9.0:internal/bodyprocessors/xml.go:377-379`); `GHSA-3v33-7v5w-rmcf` is the argument limit above.
#[test]
fn a_document_that_ends_before_its_root_closes_is_a_body_error_ghsa_x956() {
    assert_eq!(
        xml_body_error("", b"<r><a>1' UNION SELECT").as_deref(),
        Some("XML: XML syntax error on line 1: unexpected EOF")
    );
}

/// A body that is no XML document, and one nested deeper than `SecRequestBodyJsonDepthLimit`, are body errors
/// (`coraza v3.9.0:internal/bodyprocessors/xml.go:394-397`, `:454-456`).
#[test]
fn no_document_and_too_deep_a_document_are_body_errors() {
    assert_eq!(
        xml_body_error("", b"test").as_deref(),
        Some("XML: body is not an XML document")
    );
    assert_eq!(
        xml_body_error("SecRequestBodyJsonDepthLimit 2\n", b"<a><b><c/></b></a>").as_deref(),
        Some("XML: max recursion reached while reading xml object")
    );
}
