//! The evaluator, driven the way a caller drives it: SecLang text in, a request through the transaction, a verdict
//! out. Each test names the behaviour it pins and the Coraza line it follows.

use std::net::{IpAddr, Ipv4Addr};

use crate::{
    Connection, Error, Interruption, Phase, Program, Resolver, Severity, Source, Transaction,
    Verdict,
};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

fn program(rules: &str) -> Program {
    let sources = [Source {
        name: "test.conf",
        text: rules.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn transaction(program: &Program) -> Transaction<'_, '_> {
    program.transaction(Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_port: 40_000,
        server_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port: 80,
    })
}

/// What CRS's `crs-setup.conf` does for the phases that have no built-in default (`coraza
/// 4e7f9751:internal/seclang/rule_parser.go:21`: only phase 2 logs by default).
const DEFAULTS: &str = r#"
SecDefaultAction "phase:1,log,auditlog,pass"
SecDefaultAction "phase:5,log,auditlog,pass"
"#;

/// A GET of `uri` with a `Host` header, through every phase.
fn run(rules: &str, uri: &str) -> Verdict {
    let program = program(&format!("{DEFAULTS}{rules}"));
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", uri.as_bytes(), b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    transaction.process_request_headers().expect("phase 1");
    transaction.process_request_body().expect("phase 2");
    transaction.process_logging().expect("phase 5")
}

fn ids(verdict: &Verdict) -> Vec<u32> {
    verdict.matched_rules.iter().map(|rule| rule.id).collect()
}

/// The parapet regression (`docs/research/prior-art.md`): actions run once per matched value, not once per rule
/// (`coraza 4e7f9751:internal/corazawaf/rule.go:296-317`, `matchVariable` is called for every match).
#[test]
fn each_matched_value_runs_the_actions() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^[0-9]$" "id:1,phase:1,pass,nolog,setvar:tx.hits=+1"
SecRule TX:hits "@eq 3" "id:2,phase:1,pass,log,msg:'three'"
SecRule TX:hits "@eq 1" "id:3,phase:1,pass,log,msg:'one'"
"#,
        "/?a=1&b=2&c=3&d=x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A value that does not match runs nothing: only `a` and `c` match, so the counter is 2.
#[test]
fn a_value_that_does_not_match_runs_no_action() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^[0-9]$" "id:1,phase:1,pass,nolog,setvar:tx.hits=+1"
SecRule TX:hits "@eq 2" "id:2,phase:1,pass,log"
"#,
        "/?a=1&b=x&c=3",
    );
    assert_eq!(ids(&verdict), [2]);
}

#[test]
fn deny_interrupts_with_its_status() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:10,phase:1,deny,status:406,msg:'evil'"
"#,
        "/evil",
    );
    assert_eq!(
        verdict.interruption,
        Some(Interruption {
            rule_id: 10,
            status: 406,
            phase: Phase::RequestHeaders,
        })
    );
    assert_eq!(verdict.would_interrupt, None);
    assert_eq!(ids(&verdict), [10]);
}

/// `deny` without `status` is 403 (`coraza 4e7f9751:internal/actions/deny.go:36-42`).
#[test]
fn deny_defaults_to_403() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:10,phase:2,deny"
"#,
        "/evil",
    );
    assert_eq!(
        verdict.interruption.map(|interruption| interruption.status),
        Some(403)
    );
}

/// An interrupted request skips the rest of its phase and the next phase (`rulegroup.go:188`), but phase 5 runs
/// (D4).
#[test]
fn an_interruption_in_phase_1_skips_phase_2_and_logging_still_runs() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:1,phase:1,deny,msg:'first'"
SecRule REQUEST_URI "@contains evil" "id:2,phase:1,pass,msg:'same phase, after'"
SecRule REQUEST_URI "@contains evil" "id:3,phase:2,pass,msg:'next phase'"
SecRule REQUEST_URI "@contains evil" "id:4,phase:5,pass,msg:'logging'"
"#,
        "/evil",
    );
    assert_eq!(ids(&verdict), [1, 4]);
}

#[test]
fn skip_after_jumps_forward_to_the_marker() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains go" "id:1,phase:1,pass,msg:'skips',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'skipped'"
SecMarker END
SecRule REQUEST_URI "@contains go" "id:3,phase:1,pass,msg:'after'"
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [1, 3]);
}

/// `skipAfter` is a flow action of a rule that matched: no match, no jump.
#[test]
fn skip_after_does_not_jump_when_the_rule_does_not_match() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains nope" "id:1,phase:1,pass,msg:'no',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'runs'"
SecMarker END
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A chain fires its disruptive action only when every link matched (`rule.go:363-388`, `:401-422`); the actions of
/// the links before the failing one have already run, as in Coraza.
#[test]
fn a_chain_that_matches_in_part_fires_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,deny,msg:'chain',chain,setvar:tx.first=+1"
    SecRule REQUEST_METHOD "@streq POST" "setvar:tx.second=+1"
SecRule TX:first "@eq 1" "id:2,phase:1,pass,msg:'first ran'"
SecRule TX:second "@eq 1" "id:3,phase:1,pass,msg:'second ran'"
"#,
        "/a",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(ids(&verdict), [2]);
}

/// A matched chain is one matched rule, through its first link, and `deny` fires once.
#[test]
fn a_chain_that_matches_fully_is_one_rule_and_denies() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,deny,status:418,msg:'chain',chain"
    SecRule REQUEST_METHOD "@streq GET" "chain"
        SecRule REQUEST_HEADERS:Host "@contains example" ""
"#,
        "/a",
    );
    assert_eq!(ids(&verdict), [1]);
    assert_eq!(
        verdict.interruption.map(|interruption| interruption.status),
        Some(418)
    );
}

/// `MATCHED_VAR_NAME` and `MATCHED_VAR` are the last link's, and the chain's message is expanded after it
/// (`rule.go:390-399`).
#[test]
fn a_chains_message_reads_what_the_last_link_matched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'%{matched_var_name}=%{matched_var}',chain"
    SecRule REQUEST_METHOD "@streq GET" ""
"#,
        "/a",
    );
    assert_eq!(
        verdict
            .matched_rules
            .first()
            .map(|rule| rule.msg.as_slice()),
        Some(&b"REQUEST_METHOD=GET"[..])
    );
}

/// Under `DetectionOnly` every rule runs, the first interruption is recorded and nothing is interrupted
/// (`coraza 4e7f9751:internal/corazawaf/transaction.go:340-352`); the rule is still a matched rule.
#[test]
fn detection_only_records_the_first_interruption_and_goes_on() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains evil" "id:1,phase:1,deny,status:401,msg:'first'"
SecRule REQUEST_URI "@contains evil" "id:2,phase:1,deny,status:402,msg:'second'"
SecRule REQUEST_URI "@contains evil" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/evil",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(
        verdict.would_interrupt,
        Some(Interruption {
            rule_id: 1,
            status: 401,
            phase: Phase::RequestHeaders,
        })
    );
    assert_eq!(ids(&verdict), [1, 2, 3]);
}

/// `ctl:ruleEngine=Off` stops the rules after it, in its phase and in the later ones
/// (`rulegroup.go:305-311`, `transaction.go:928`).
#[test]
fn ctl_rule_engine_off_stops_the_evaluation() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,msg:'turns off',ctl:ruleEngine=Off"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,msg:'same phase'"
SecRule REQUEST_URI "@contains x" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// `ctl:ruleEngine=DetectionOnly` turns blocking off for the rest of the request.
#[test]
fn ctl_rule_engine_detection_only_stops_interrupting() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,deny,msg:'deny'"
SecRule REQUEST_URI "@contains x" "id:3,phase:2,pass,msg:'still runs'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt.map(|i| i.rule_id), Some(2));
    assert_eq!(ids(&verdict), [2, 3]);
}

#[test]
fn a_nolog_rule_is_not_in_the_verdict_but_runs() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,setvar:tx.seen=1"
SecRule TX:seen "@eq 1" "id:2,phase:1,pass,msg:'saw it'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A rule that matches nothing is not logged.
#[test]
fn a_rule_that_does_not_match_is_not_in_the_verdict() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains y" "id:1,phase:1,pass,msg:'no'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [] as [u32; 0]);
}

/// `severity`, `tag`, `msg`, `logdata` reach the verdict, macros expanded: `%{TX.0}` is the capture, and
/// `%{MATCHED_VAR_NAME}` is spelled as the request spelled the key (`transaction.go:555-573`).
#[test]
fn the_verdict_carries_severity_tags_message_and_expanded_logdata() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^(a+)(b+)$" "id:7,phase:2,pass,capture,severity:CRITICAL,tag:'t1',tag:'t2',msg:'found %{tx.1}',logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR} %{tx.0} %{tx.2}'"
"#,
        "/?Name=aabbb",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(rule.id, 7);
    assert_eq!(rule.severity, Some(Severity::Critical));
    assert_eq!(rule.tags, ["t1", "t2"]);
    assert_eq!(rule.msg, b"found aa");
    assert_eq!(rule.log_data, b"ARGS:Name=aabbb aabbb bbb");
}

/// A transformation runs before the operator, and `MATCHED_VAR` is what the operator saw (`transaction.go:555-573`).
#[test]
fn the_operator_sees_the_transformed_value() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@streq abc" "id:1,phase:1,pass,t:lowercase,t:urlDecodeUni,msg:'%{matched_var}'"
"#,
        "/?q=%41BC",
    );
    assert_eq!(
        verdict.matched_rules.first().map(|r| r.msg.as_slice()),
        Some(&b"abc"[..])
    );
}

/// `setvar` reads macros, adds, subtracts and deletes (`setvar.go:114-203`).
#[test]
fn setvar_sets_adds_subtracts_and_deletes() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.a=+3,setvar:tx.a=-1,setvar:tx.b=%{tx.a},setvar:tx.c=1,setvar:!tx.c"
SecRule TX:a "@eq 7" "id:2,phase:1,pass,msg:'a'"
SecRule TX:b "@eq 7" "id:3,phase:1,pass,msg:'b'"
SecRule &TX:c "@eq 0" "id:4,phase:1,pass,msg:'c'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3, 4]);
}

/// The profile's scoring is `setvar` and `@ge`, nothing else (D9): 949110 compares the score with a threshold the
/// setup snapshot (D54) holds, so a different threshold changes the verdict without touching the engine.
#[test]
fn anomaly_scoring_emerges_from_setvar_and_the_threshold_of_the_snapshot() {
    let rules = |threshold: u32| {
        format!(
            r#"
SecRuleEngine On
SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold={threshold},setvar:tx.critical_anomaly_score=5"
SecRule ARGS "@contains bad" "id:920001,phase:2,pass,msg:'bad',severity:CRITICAL,setvar:'tx.blocking_inbound_anomaly_score=+%{{tx.critical_anomaly_score}}'"
SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge %{{tx.inbound_anomaly_score_threshold}}" "id:949110,phase:2,deny,status:403,msg:'Inbound Anomaly Score Exceeded (Total Score: %{{tx.blocking_inbound_anomaly_score}})'"
"#
        )
    };
    let blocked = run(&rules(5), "/?a=bad&b=bad");
    assert_eq!(ids(&blocked), [920_001, 949_110]);
    // Two values matched, so the rule scored twice: 10, per matched value.
    assert_eq!(blocked.blocking_anomaly_score, 10);
    assert_eq!(
        blocked
            .interruption
            .map(|interruption| interruption.rule_id),
        Some(949_110)
    );
    assert_eq!(
        blocked.matched_rules.last().map(|rule| rule.msg.as_slice()),
        Some(&b"Inbound Anomaly Score Exceeded (Total Score: 10)"[..])
    );

    let passed = run(&rules(11), "/?a=bad&b=bad");
    assert_eq!(ids(&passed), [920_001]);
    assert_eq!(passed.blocking_anomaly_score, 10);
    assert_eq!(passed.interruption, None);
}

#[test]
fn initcol_is_a_runtime_error() {
    let program = program(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:5,phase:1,pass,initcol:ip=%{remote_addr}"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", b"/x", b"HTTP/1.1");
    let error = transaction
        .process_request_headers()
        .expect_err("initcol does not run");
    assert!(matches!(error, Error::InitCol { rule_id: 5 }));
}

/// `SecAction` has no target and matches once; `MATCHED_VARS` is emptied before each rule (`rulegroup.go:281-283`).
#[test]
fn matched_vars_is_emptied_before_each_rule() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog"
SecRule &MATCHED_VARS "@eq 0" "id:2,phase:1,pass,msg:'emptied'"
"#,
        "/?a=1",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A rule with no value to inspect does not match, negated or not (`rule.go:238-354`: the operator runs once per
/// value).
#[test]
fn a_negated_operator_on_no_value_does_not_match() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:missing "!@rx x" "id:1,phase:1,pass,msg:'no value'"
SecRule ARGS:a "!@rx x" "id:2,phase:1,pass,msg:'value'"
"#,
        "/?a=1",
    );
    assert_eq!(ids(&verdict), [2]);
}

// The phase guard (D58). Coraza skips a call out of order silently on `lastPhase` (`transaction.go:933-937`,
// `:1113-1127`); the engine returns `Error::PhaseOrder`.

fn is_out_of_order(
    result: &Result<Option<Interruption>, Error>,
    expected_called: Phase,
    expected_last: Option<Phase>,
) -> bool {
    matches!(
        result,
        Err(Error::PhaseOrder { called, last }) if *called == expected_called && *last == expected_last
    )
}

#[test]
fn phase_1_twice_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", b"/", b"HTTP/1.1");
    transaction.process_request_headers().expect("first call");
    assert!(is_out_of_order(
        &transaction.process_request_headers(),
        Phase::RequestHeaders,
        Some(Phase::RequestHeaders),
    ));
}

#[test]
fn phase_2_twice_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    transaction.process_request_headers().expect("phase 1");
    transaction.process_request_body().expect("first call");
    assert!(is_out_of_order(
        &transaction.process_request_body(),
        Phase::RequestBody,
        Some(Phase::RequestBody),
    ));
}

#[test]
fn the_body_before_the_headers_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    assert!(is_out_of_order(
        &transaction.process_request_body(),
        Phase::RequestBody,
        None,
    ));
}

#[test]
fn the_headers_after_the_body_are_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    transaction.process_request_headers().expect("phase 1");
    transaction.process_request_body().expect("phase 2");
    assert!(is_out_of_order(
        &transaction.process_request_headers(),
        Phase::RequestHeaders,
        Some(Phase::RequestBody),
    ));
}

/// A refused call runs nothing: the rules do not run a second time, so the score does not double.
#[test]
fn a_refused_call_does_not_run_the_rules_again() {
    let program = program(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.blocking_inbound_anomaly_score=+5"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.process_request_headers().expect("phase 1");
    transaction
        .process_request_headers()
        .expect_err("phase 1 again");
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.blocking_anomaly_score, 5);
}

/// Phase 5 follows whatever ran, or nothing: an integration that stops at an interruption skips the body.
#[test]
fn logging_runs_after_any_phase_or_none() {
    let program = program("SecRuleEngine On\n");
    transaction(&program).process_logging().expect("no phase");
    let mut headers_only = transaction(&program);
    headers_only.process_request_headers().expect("phase 1");
    headers_only.process_logging().expect("after phase 1");
}

// What a chain does around `ctl:ruleEngine=Off` (`rule.go:363-388`: `IsRuleEngineOff` is checked before every link
// after the first; `rulegroup.go:305-311`: the loop stops after the rule).

/// Off from the first link: the next link never runs, so the chain does not match: no message, no interruption, and
/// none of the rules after it.
#[test]
fn rule_engine_off_in_the_first_link_ends_the_chain_unmatched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,msg:'chain',chain,ctl:ruleEngine=Off,setvar:tx.first=1"
    SecRule REQUEST_METHOD "@streq GET" "setvar:tx.second=1"
SecRule TX:second "@eq 1" "id:2,phase:1,pass,msg:'second ran'"
SecRule TX:first "@eq 1" "id:3,phase:1,pass,msg:'after'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(ids(&verdict), [] as [u32; 0]);
}

/// Off from the last link: that link matched, so the chain matched; nothing after it runs. The engine is Off, so no
/// interruption is kept.
#[test]
fn rule_engine_off_in_the_last_link_still_matches_the_chain() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,msg:'chain',chain"
    SecRule REQUEST_METHOD "@streq GET" "ctl:ruleEngine=Off"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,msg:'after'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1]);
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, None);
}

// `skipAfter`: a marker that is absent, or that follows no rule of the phase, is a compile error (pinned in
// `compile/tests.rs`: `skip_after_an_unknown_marker_names_the_rule`).

/// A jump to a marker with no op after it ends the phase (`rulegroup.go:184-312`: the loop ends with the rules).
#[test]
fn skip_after_to_a_marker_at_the_end_ends_the_phase() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains go" "id:1,phase:1,pass,msg:'skips',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'skipped'"
SecMarker END
SecRule REQUEST_URI "@contains go" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [1, 3]);
}

/// A chain whose first link does not match stops there: nothing of the second link runs.
#[test]
fn a_chain_whose_first_link_does_not_match_runs_no_later_link() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains nope" "id:1,phase:1,deny,msg:'chain',chain,setvar:tx.first=+1"
    SecRule REQUEST_METHOD "@streq GET" "setvar:tx.second=+1"
SecRule &TX:first "@eq 0" "id:2,phase:1,pass,msg:'first did not run'"
SecRule &TX:second "@eq 0" "id:3,phase:1,pass,msg:'second did not run'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [2, 3]);
    assert_eq!(verdict.interruption, None);
}

/// A link after the first runs its actions once per matched value, as the first does (`rule.go:296-317`).
#[test]
fn a_later_link_matching_several_values_runs_its_actions_for_each() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,nolog,chain"
    SecRule ARGS "@rx ^[0-9]$" "setvar:tx.hits=+1"
SecRule TX:hits "@eq 3" "id:2,phase:1,pass,msg:'three'"
"#,
        "/?a=1&b=2&c=3&d=x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// `MATCHED_VARS` is emptied per rule, not per link: a later link sees what the earlier ones matched
/// (`rulegroup.go:281-283` empties it before the rule, `rule.go:363-388` runs the links inside it).
#[test]
fn matched_vars_accumulates_across_the_links_of_a_chain() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "@rx ." "id:1,phase:1,pass,msg:'chain',chain"
    SecRule ARGS:b "@rx ." "chain"
        SecRule &MATCHED_VARS "@eq 2" ""
"#,
        "/?a=1&b=2",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// Under `DetectionOnly` a phase 5 `deny` is only recorded: the first interruption stands as `would_interrupt`, and
/// the phase of the interruption is the logging one.
#[test]
fn detection_only_records_a_phase_5_deny() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains x" "id:1,phase:5,deny,status:402,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(
        verdict.would_interrupt,
        Some(Interruption {
            rule_id: 1,
            status: 402,
            phase: Phase::Logging,
        })
    );
}

/// An earlier interruption stays the one reported: the phase 5 rule does not replace it under `DetectionOnly`.
#[test]
fn detection_only_keeps_the_first_interruption_over_a_phase_5_deny() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,status:401,msg:'first'"
SecRule REQUEST_URI "@contains x" "id:2,phase:5,deny,status:402,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(
        verdict
            .would_interrupt
            .map(|interruption| interruption.rule_id),
        Some(1)
    );
    assert_eq!(ids(&verdict), [1, 2]);
}

/// With the engine `On`, the phase 5 `deny` is the verdict's interruption (nobody is left to enforce it, D58).
#[test]
fn a_phase_5_deny_is_the_interruption_of_the_verdict() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:5,deny,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(
        verdict.interruption,
        Some(Interruption {
            rule_id: 1,
            status: 403,
            phase: Phase::Logging,
        })
    );
}

// `setvar` edge cases (`setvar.go:114-203`).

/// Deleting a key that is not there does nothing (`:150-152`, `Remove` of a missing key).
#[test]
fn setvar_delete_of_a_missing_key_does_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:!tx.missing,setvar:tx.kept=1"
SecRule &TX:missing "@eq 0" "id:2,phase:1,pass,msg:'still missing'"
SecRule TX:kept "@eq 1" "id:3,phase:1,pass,msg:'the next setvar ran'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

/// `=+` on a current value that is not a number leaves it alone (`:184-193`: `Atoi` of the current value fails,
/// the error is logged and the action returns).
#[test]
fn setvar_add_to_a_non_numeric_value_leaves_it() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=abc,setvar:tx.a=+1,setvar:tx.b=abc,setvar:tx.b=-1"
SecRule TX:a "@streq abc" "id:2,phase:1,pass,msg:'a kept'"
SecRule TX:b "@streq abc" "id:3,phase:1,pass,msg:'b kept'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

/// A key that expands to nothing sets nothing (`:115-120`: logged and skipped); no entry with an empty key appears.
#[test]
fn setvar_with_a_key_that_expands_to_nothing_does_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.%{tx.unset}=1',setvar:tx.after=1"
SecRule &TX:/^$/ "@eq 0" "id:2,phase:1,pass,msg:'no empty key'"
SecRule TX:after "@eq 1" "id:3,phase:1,pass,msg:'the next setvar ran'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

// The message of a matched rule (`transaction.go:621-628`: the first match whose message is not empty gives the
// message and its data; `rule.go:390-399`: a chain's is expanded once, from the starter, after the last link).

/// The last link of a chain has no `msg` (CRS never gives one to a link): the chain's message is still the
/// starter's.
#[test]
fn a_chain_whose_last_link_has_no_message_keeps_the_starters() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'starter',logdata:'data',chain"
    SecRule REQUEST_METHOD "@streq GET" "chain"
        SecRule REQUEST_HEADERS:Host "@contains example" ""
"#,
        "/a",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(
        (rule.msg.as_slice(), rule.log_data.as_slice()),
        (&b"starter"[..], &b"data"[..])
    );
}

/// A message that expands to nothing leaves the data empty too: Coraza keeps the data only of a match that gave a
/// message.
#[test]
fn an_empty_message_drops_the_logdata() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'%{tx.unset}',logdata:'data'"
"#,
        "/a",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert!(rule.msg.is_empty() && rule.log_data.is_empty());
}

/// A rule that matches several values takes the message of the first match whose message is not empty, and the
/// data of that match.
#[test]
fn the_first_non_empty_message_of_several_matches_wins() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^x?$" "id:1,phase:1,pass,msg:'%{matched_var}',logdata:'at %{matched_var_name}'"
"#,
        "/?a=&b=x&c=x",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(
        (rule.msg.as_slice(), rule.log_data.as_slice()),
        (&b"x"[..], &b"at ARGS:b"[..])
    );
}
